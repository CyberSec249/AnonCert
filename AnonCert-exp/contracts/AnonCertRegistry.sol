// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.11;

/// @title AnonCert CA contract: DPCEOper records, BCCBF, rollback and tracing approvals.
/// @notice Each record is authenticated by the transaction signature of a registered
///         CA account (FISCO BCOS verifies it natively); `ca` in a record identifies
///         the responsible CA (the ca_pk field of DPCEOper).
contract AnonCertRegistry {
    uint8 constant ISSUE = 0;
    uint8 constant UPDATE = 1;
    uint8 constant REVOKE = 2;
    uint8 constant ROLLBACK = 3;

    struct Oper {
        uint8 operType;
        uint8 state;            // cert_target_state: 1 valid, 0 invalid
        address ca;             // responsible CA (ca_pk)
        bytes32 certAddr;       // CID digest of the off-chain certificate
        uint64 latestValidOper; // 0 encodes "bottom"
        uint64 preOper;         // 0 encodes "bottom"
        uint64 timestamp;
    }

    address public admin;
    uint8 public threshold;
    uint32 public caCount;
    mapping(address => bool) public isCA;

    Oper[] private opers;                         // oper_id = index + 1
    mapping(bytes32 => uint64) public latestOper; // latest oper_id per certificate
    mapping(bytes32 => uint64) public notAfterOf; // expiry, in block.timestamp units

    // ---------------- BCCBF ----------------
    uint256 public mu;      // number of cells
    uint256 public cellW;   // W, bits per cell (divides 256)
    uint256 public ctrW;    // w, bits per counter
    uint256 public kappa;   // counters per cell = number of hash functions
    uint256 public ctrMask;
    mapping(uint256 => uint256) private slots;    // 256-bit storage slots
    mapping(bytes32 => bool) public inFilter;
    uint256 public filterCount;

    // ---------------- approvals ----------------
    mapping(uint64 => mapping(address => bool)) private rbApproved; // revoked oper id -> CA -> approved
    mapping(uint64 => uint32) public rbApprovals;
    mapping(bytes32 => mapping(address => bool)) private trApproved;
    mapping(bytes32 => uint32) public trApprovals;

    event OperRecorded(uint64 indexed operId, bytes32 indexed certAddr, uint8 operType, uint8 state);
    event TracingAuthorized(bytes32 indexed requestHash, bytes32 indexed certAddr);

    modifier onlyCA() {
        require(isCA[msg.sender], "not a registered CA");
        _;
    }

    modifier onlyAdmin() {
        require(msg.sender == admin, "not admin");
        _;
    }

    constructor(address[] memory cas, uint8 t, uint256 _mu, uint256 _W, uint256 _w, uint256 _kappa) {
        require(256 % _W == 0 && _kappa * _w <= _W && _w > 0 && _kappa > 0, "bad BCCBF params");
        admin = msg.sender;
        threshold = t;
        for (uint256 i = 0; i < cas.length; i++) {
            if (!isCA[cas[i]]) {
                isCA[cas[i]] = true;
                caCount++;
            }
        }
        mu = _mu;
        cellW = _W;
        ctrW = _w;
        kappa = _kappa;
        ctrMask = (uint256(1) << _w) - 1;
    }

    // =====================================================================
    // DPCEOper lifecycle
    // =====================================================================
    function issue(bytes32 certAddr, uint64 notAfter) external onlyCA returns (uint64 id) {
        require(latestOper[certAddr] == 0, "CID already registered");
        id = _push(ISSUE, 1, certAddr, 0, 0);
        notAfterOf[certAddr] = notAfter;
    }

    /// @param expectedPre must equal the certificate's latest operation (replay protection)
    function revoke(bytes32 certAddr, uint64 expectedPre) external onlyCA returns (uint64 id) {
        id = _invalidate(REVOKE, certAddr, expectedPre);
    }

    /// Update record of the old certificate (oper_type = 1); the replacement is issued separately.
    function update(bytes32 certAddr, uint64 expectedPre) external onlyCA returns (uint64 id) {
        id = _invalidate(UPDATE, certAddr, expectedPre);
    }

    function _invalidate(uint8 operType, bytes32 certAddr, uint64 expectedPre) internal returns (uint64 id) {
        uint64 pre = latestOper[certAddr];
        require(pre != 0 && pre == expectedPre, "pre_oper is not the latest operation");
        Oper storage p = opers[pre - 1];
        require(p.state == 1, "certificate is not valid");
        id = _push(operType, 0, certAddr, pre, pre);
        _bfInsert(certAddr);
    }

    /// Approve the rollback of a wrongful revocation; executes when `threshold` CAs approved.
    function approveRollback(bytes32 certAddr, uint64 revokedOper) external onlyCA returns (uint64 id) {
        require(latestOper[certAddr] == revokedOper && revokedOper != 0, "not the latest operation");
        Oper storage r = opers[revokedOper - 1];
        require(r.operType == REVOKE && r.state == 0, "not a revocation");
        require(!rbApproved[revokedOper][msg.sender], "already approved");
        rbApproved[revokedOper][msg.sender] = true;
        rbApprovals[revokedOper] += 1;
        if (rbApprovals[revokedOper] >= threshold) {
            uint64 newId = uint64(opers.length + 1);
            // latest_valid_oper of a rollback record references the record itself
            id = _push(ROLLBACK, 1, certAddr, newId, revokedOper);
            _bfDelete(certAddr);
        }
    }

    /// Remove an expired revoked certificate from the BCCBF.
    function deleteExpired(bytes32 certAddr) external returns (bool) {
        require(inFilter[certAddr], "not in filter");
        require(block.timestamp > notAfterOf[certAddr], "certificate not expired");
        return _bfDelete(certAddr);
    }

    /// Record an authorized tracing request once `threshold` CAs approved it.
    function approveTracing(bytes32 certAddr, bytes32 requestHash) external onlyCA returns (bool authorized) {
        require(!trApproved[requestHash][msg.sender], "already approved");
        trApproved[requestHash][msg.sender] = true;
        trApprovals[requestHash] += 1;
        authorized = trApprovals[requestHash] >= threshold;
        if (trApprovals[requestHash] == threshold) {
            emit TracingAuthorized(requestHash, certAddr);
        }
    }

    function _push(uint8 operType, uint8 state, bytes32 certAddr, uint64 latestValid, uint64 pre)
        internal returns (uint64 id)
    {
        Oper storage o = opers.push();
        o.operType = operType;
        o.state = state;
        o.ca = msg.sender;
        o.certAddr = certAddr;
        o.latestValidOper = latestValid;
        o.preOper = pre;
        o.timestamp = uint64(block.timestamp);
        id = uint64(opers.length);
        latestOper[certAddr] = id;
        emit OperRecorded(id, certAddr, operType, state);
    }

    // =====================================================================
    // BCCBF (Algorithms 1 and 2)
    // =====================================================================
    function _pos(bytes32 x, uint256 i) internal view returns (uint256) {
        uint256 word = uint256(keccak256(abi.encodePacked(x, uint8(i / 8))));
        return ((word >> (32 * (i % 8))) & 0xffffffff) % mu;
    }

    function _read(uint256 off) internal view returns (uint256) {
        return (slots[off >> 8] >> (off & 255)) & ctrMask;
    }

    function _write(uint256 off, uint256 v) internal {
        uint256 s = off >> 8;
        uint256 sh = off & 255;
        slots[s] = (slots[s] & ~(ctrMask << sh)) | (v << sh);
    }

    function _bfInsert(bytes32 x) internal returns (bool) {
        if (inFilter[x]) {
            return true;
        }
        for (uint256 i = 0; i < kappa; i++) {
            uint256 off = _pos(x, i) * cellW + i * ctrW;
            uint256 c = _read(off);
            if (c < ctrMask) {
                _write(off, c + 1);
            }
        }
        inFilter[x] = true;
        filterCount++;
        return true;
    }

    function _bfDelete(bytes32 x) internal returns (bool) {
        if (!inFilter[x]) {
            return false;
        }
        uint256[] memory offs = new uint256[](kappa);
        uint256[] memory vals = new uint256[](kappa);
        for (uint256 i = 0; i < kappa; i++) {
            offs[i] = _pos(x, i) * cellW + i * ctrW;
            vals[i] = _read(offs[i]);
            if (vals[i] == 0) {
                return false;
            }
        }
        for (uint256 i = 0; i < kappa; i++) {
            if (vals[i] < ctrMask) {
                _write(offs[i], vals[i] - 1);
            }
        }
        inFilter[x] = false;
        filterCount--;
        return true;
    }

    // =====================================================================
    // Views used by verifiers and experiments
    // =====================================================================
    function query(bytes32 x) external view returns (bool) {
        for (uint256 i = 0; i < kappa; i++) {
            if (_read(_pos(x, i) * cellW + i * ctrW) == 0) {
                return false;
            }
        }
        return true;
    }

    function slotCount() public view returns (uint256) {
        return (mu * cellW + 255) / 256;
    }

    function getSlots(uint256 start, uint256 count) external view returns (uint256[] memory out) {
        uint256 total = slotCount();
        if (start >= total) {
            return new uint256[](0);
        }
        if (start + count > total) {
            count = total - start;
        }
        out = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            out[i] = slots[start + i];
        }
    }

    function operCount() external view returns (uint64) {
        return uint64(opers.length);
    }

    function getOper(uint64 id) external view returns (
        uint8 operType, uint8 state, address ca, bytes32 certAddr,
        uint64 latestValidOper, uint64 preOper, uint64 timestamp)
    {
        Oper storage o = opers[id - 1];
        return (o.operType, o.state, o.ca, o.certAddr, o.latestValidOper, o.preOper, o.timestamp);
    }

    /// Batch read of records [start, start+count) for verifier synchronization.
    function getOpers(uint64 start, uint64 count) external view returns (
        uint8[] memory types, uint8[] memory states, bytes32[] memory certs,
        uint64[] memory latestValid, uint64[] memory pre)
    {
        uint64 total = uint64(opers.length);
        if (start == 0) {
            start = 1;
        }
        if (start > total) {
            count = 0;
        } else if (start + count - 1 > total) {
            count = total - start + 1;
        }
        types = new uint8[](count);
        states = new uint8[](count);
        certs = new bytes32[](count);
        latestValid = new uint64[](count);
        pre = new uint64[](count);
        for (uint64 i = 0; i < count; i++) {
            Oper storage o = opers[start + i - 1];
            types[i] = o.operType;
            states[i] = o.state;
            certs[i] = o.certAddr;
            latestValid[i] = o.latestValidOper;
            pre[i] = o.preOper;
        }
    }

    // =====================================================================
    // Experiment helpers (admin only): preload background filter state
    // =====================================================================
    function bulkLoadSlots(uint256[] calldata idx, uint256[] calldata values) external onlyAdmin {
        require(idx.length == values.length, "length mismatch");
        for (uint256 i = 0; i < idx.length; i++) {
            slots[idx[i]] = values[i];
        }
    }
}

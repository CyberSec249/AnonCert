// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.11;

/// @title CertChain baseline (Chen et al., INFOCOM 2018) re-implemented on FISCO BCOS.
/// CertOper records with forward traceability (last operation pointer) and a
/// Dual Counting Bloom Filter (CBF1: valid certificates, CBF2: revoked certificates)
/// with byte-wide counters. Bookkeeper consensus is replaced by FISCO BCOS PBFT.
contract CertChainRegistry {
    uint8 constant REG = 0;
    uint8 constant UPD = 1;
    uint8 constant REV = 2;

    struct CertOper {
        uint8 operType;       // 0 registration, 1 update, 2 revocation
        uint64 timestamp;
        uint64 notAfter;
        uint64 lastOperIdx;   // last operation of the same subject (0 = none): forward traceability
        uint64 blockHeight;
        address operator;
        bytes32 certHash;     // Current Certificate Hash
        bytes32 subjectHash;  // keccak256(Subject Name)
        bytes data;           // encoded CertOper: version, signature algorithm, signature value,
                              // extension, subject name, operator name, type, timestamps, hash
    }

    address public admin;
    mapping(address => bool) public isCA;
    CertOper[] private opers;
    mapping(bytes32 => uint64) public latestBySubject; // subjectHash -> op index
    mapping(bytes32 => uint64) public latestByCert;    // certHash -> op index

    // DCBF
    uint256 public m1;
    uint256 public m2;
    uint256 public k;
    uint256 public width;    // counter width in bits (8 = byte-wide)
    uint256 public maxv;
    mapping(uint256 => uint256) private cbf1;
    mapping(uint256 => uint256) private cbf2;

    event OperRecorded(uint64 indexed idx, bytes32 indexed certHash, uint8 operType);

    modifier onlyCA() {
        require(isCA[msg.sender], "not a CA");
        _;
    }

    modifier onlyAdmin() {
        require(msg.sender == admin, "not admin");
        _;
    }

    constructor(address[] memory cas, uint256 _m1, uint256 _m2, uint256 _k, uint256 _width) {
        require(256 % _width == 0, "bad width");
        admin = msg.sender;
        for (uint256 i = 0; i < cas.length; i++) {
            isCA[cas[i]] = true;
        }
        m1 = _m1;
        m2 = _m2;
        k = _k;
        width = _width;
        maxv = _width >= 256 ? type(uint256).max : (uint256(1) << _width) - 1;
    }

    // ---------------- certificate operations ----------------
    function register(bytes32 subjectHash, bytes32 certHash, uint64 notAfter, bytes calldata certOper)
        external onlyCA returns (uint64 idx)
    {
        idx = _record(REG, subjectHash, certHash, notAfter, certOper);
        _cbfInsert(1, certHash);
    }

    function update(bytes32 subjectHash, bytes32 oldCertHash, bytes32 newCertHash, uint64 notAfter,
                    bytes calldata certOper) external onlyCA returns (uint64 idx)
    {
        idx = _record(UPD, subjectHash, newCertHash, notAfter, certOper);
        _cbfDelete(1, oldCertHash);
        _cbfInsert(1, newCertHash);
    }

    function revoke(bytes32 subjectHash, bytes32 certHash, uint64 notAfter, bytes calldata certOper)
        external onlyCA returns (uint64 idx)
    {
        idx = _record(REV, subjectHash, certHash, notAfter, certOper);
        _cbfDelete(1, certHash);
        _cbfInsert(2, certHash);
    }

    function _record(uint8 operType, bytes32 subjectHash, bytes32 certHash, uint64 notAfter,
                     bytes calldata certOper) internal returns (uint64 idx)
    {
        CertOper storage o = opers.push();
        o.operType = operType;
        o.timestamp = uint64(block.timestamp);
        o.notAfter = notAfter;
        o.lastOperIdx = operType == REG ? 0 : latestBySubject[subjectHash];
        o.blockHeight = uint64(block.number);
        o.operator = msg.sender;
        o.certHash = certHash;
        o.subjectHash = subjectHash;
        o.data = certOper;
        idx = uint64(opers.length);
        latestBySubject[subjectHash] = idx;
        latestByCert[certHash] = idx;
        emit OperRecorded(idx, certHash, operType);
    }

    // ---------------- DCBF ----------------
    function _pos(bytes32 x, uint256 i, uint256 m) internal pure returns (uint256) {
        uint256 word = uint256(keccak256(abi.encodePacked(x, uint8(i / 8))));
        return ((word >> (32 * (i % 8))) & 0xffffffff) % m;
    }

    function _read(uint256 which, uint256 p) internal view returns (uint256) {
        uint256 per = 256 / width;
        uint256 s = p / per;
        uint256 sh = (p % per) * width;
        uint256 word = which == 1 ? cbf1[s] : cbf2[s];
        return width == 256 ? word : (word >> sh) & maxv;
    }

    function _write(uint256 which, uint256 p, uint256 v) internal {
        uint256 per = 256 / width;
        uint256 s = p / per;
        uint256 sh = (p % per) * width;
        uint256 word = which == 1 ? cbf1[s] : cbf2[s];
        uint256 nw = width == 256 ? v : (word & ~(maxv << sh)) | (v << sh);
        if (which == 1) {
            cbf1[s] = nw;
        } else {
            cbf2[s] = nw;
        }
    }

    function _cbfInsert(uint256 which, bytes32 x) internal {
        uint256 m = which == 1 ? m1 : m2;
        for (uint256 i = 0; i < k; i++) {
            uint256 p = _pos(x, i, m);
            uint256 c = _read(which, p);
            if (c < maxv) {
                _write(which, p, c + 1);
            }
        }
    }

    function _cbfDelete(uint256 which, bytes32 x) internal {
        uint256 m = which == 1 ? m1 : m2;
        for (uint256 i = 0; i < k; i++) {
            uint256 p = _pos(x, i, m);
            uint256 c = _read(which, p);
            if (c > 0 && c < maxv) {
                _write(which, p, c - 1);
            }
        }
    }

    function _contains(uint256 which, bytes32 x) internal view returns (bool) {
        uint256 m = which == 1 ? m1 : m2;
        for (uint256 i = 0; i < k; i++) {
            if (_read(which, _pos(x, i, m)) == 0) {
                return false;
            }
        }
        return true;
    }

    /// BCHECK of CertChain: operation existence (OperCheck) + revocation check (Fig. 4).
    /// @return operExists whether the operation at operIdx records certHash
    /// @return status 1 valid, 0 revoked
    /// @return path 0: CBF2 negative, 1: CBF1 negative, 2: resolved from records
    function checkStatus(bytes32 certHash, uint64 operIdx)
        external view returns (bool operExists, uint8 status, uint8 path)
    {
        operExists = operIdx != 0 && operIdx <= opers.length && opers[operIdx - 1].certHash == certHash;
        if (!_contains(2, certHash)) {
            return (operExists, 1, 0);
        }
        if (!_contains(1, certHash)) {
            return (operExists, 0, 1);
        }
        uint64 li = latestByCert[certHash];
        bool revoked = li != 0 && opers[li - 1].operType == REV;
        return (operExists, revoked ? 0 : 1, 2);
    }

    // ---------------- views ----------------
    function operCount() external view returns (uint64) {
        return uint64(opers.length);
    }

    function getOper(uint64 idx) external view returns (
        uint8 operType, uint64 lastOperIdx, uint64 blockHeight, bytes32 certHash, bytes memory data)
    {
        CertOper storage o = opers[idx - 1];
        return (o.operType, o.lastOperIdx, o.blockHeight, o.certHash, o.data);
    }

    function bulkLoad(uint256 which, uint256[] calldata idx, uint256[] calldata values) external onlyAdmin {
        require(idx.length == values.length, "length mismatch");
        for (uint256 i = 0; i < idx.length; i++) {
            if (which == 1) {
                cbf1[idx[i]] = values[i];
            } else {
                cbf2[idx[i]] = values[i];
            }
        }
    }
}

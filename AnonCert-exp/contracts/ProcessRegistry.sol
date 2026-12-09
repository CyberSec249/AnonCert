// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.11;

/// @title PROCESS baseline (Jia et al., INFOCOM 2021) re-implemented on FISCO BCOS.
/// Revocation information signed by CAs and BORL nodes (CGBF updates) are recorded
/// in transactions (event logs). The BORL doubly linked list is confirmed by a second
/// transaction that writes the next pointer, which replaces the chameleon-hash
/// rewriting of the original design. The CGBF itself is kept locally by each node.
contract ProcessRegistry {
    struct BorlNode {
        uint8 nodeType;     // 0 insertion, 1 deletion
        uint64 prev;
        uint64 next;
        uint64 height;
        bytes32 hs;         // hash of the BORL state before the update
        bytes32 hc;         // hash of the CGBF before the update
        bytes32 updateHash;
    }

    address public admin;
    mapping(address => bool) public isNode;
    BorlNode[] private nodes;  // address = index + 1
    uint64 public tail;
    uint64 public addrIns;
    uint64 public addrDel;
    uint64 public revoCount;

    event RevocationInfo(uint64 indexed id, bytes revo, bytes sig);
    event BorlUpdate(uint64 indexed id, uint8 nodeType, bytes update);

    modifier onlyNode() {
        require(isNode[msg.sender], "not a blockchain node account");
        _;
    }

    constructor(address[] memory nodeAccounts) {
        admin = msg.sender;
        for (uint256 i = 0; i < nodeAccounts.length; i++) {
            isNode[nodeAccounts[i]] = true;
        }
    }

    /// Algorithm 2 (Package): a node records CA-signed revocation information.
    function submitRevocation(bytes calldata revo, bytes calldata sig) external onlyNode returns (uint64 id) {
        revoCount++;
        id = revoCount;
        emit RevocationInfo(id, revo, sig);
    }

    /// Algorithms 3/4: a node publishes a BORL node carrying a CGBF update.
    function submitBorl(uint8 nodeType, bytes calldata update, bytes32 hs, bytes32 hc)
        external onlyNode returns (uint64 id)
    {
        nodes.push(BorlNode(nodeType, tail, 0, uint64(block.number), hs, hc, keccak256(update)));
        id = uint64(nodes.length);
        emit BorlUpdate(id, nodeType, update);
    }

    /// Algorithms 5/6: confirm a BORL node by linking it from its predecessor.
    function confirmBorl(uint64 id) external onlyNode {
        BorlNode storage n = nodes[id - 1];
        require(n.prev == tail, "stale BORL node");
        if (tail != 0) {
            nodes[tail - 1].next = id;
        }
        tail = id;
        if (n.nodeType == 0) {
            addrIns = id;
        } else {
            addrDel = id;
        }
    }

    function nodeCount() external view returns (uint64) {
        return uint64(nodes.length);
    }

    function getNode(uint64 id) external view returns (
        uint8 nodeType, uint64 prev, uint64 next, uint64 height, bytes32 updateHash)
    {
        BorlNode storage n = nodes[id - 1];
        return (n.nodeType, n.prev, n.next, n.height, n.updateHash);
    }
}

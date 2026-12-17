// SPDX-License-Identifier: MIT
// PQWallet: per-user post-quantum smart contract wallet authenticated by ML-DSA (FIPS 204).
// Supports ETH, ERC-20, ERC-721, ERC-1155, arbitrary calls, batched execution, key rotation,
// and ERC-4337 v0.7 Account Abstraction (IAccount). NOT AUDITED.
pragma solidity ^0.8.25;

import {IMLDSA} from "../interfaces/IMLDSA.sol";
import {IAccount, PackedUserOperation} from "../interfaces/IERC4337.sol";

contract PQWallet is IAccount {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    IMLDSA public immutable mldsa;
    address public immutable entryPoint;
    address public pkAddr;   // SSTORE2 pointer holding the expanded ML-DSA public key
    bytes32 public pkHash;   // EXTCODEHASH of pkAddr
    uint256 public nonce;    // direct-execution nonce (ERC-4337 nonces are managed by EntryPoint)

    uint256 private _locked = 1;

    event Received(address indexed from, uint256 amount);
    event Executed(uint256 indexed nonce, address indexed target, uint256 value, bytes data);
    event ExecutedBatch(uint256 indexed nonce, uint256 count);
    // EntryPoint executions carry no direct nonce; the EntryPoint's UserOperationEvent identifies them.
    event ExecutedFromEntryPoint(address indexed target, uint256 value, bytes data);
    event ExecutedBatchFromEntryPoint(uint256 count);
    event KeyRotated(address indexed oldPkAddr, address indexed newPkAddr, bytes32 newPkHash);

    modifier nonReentrant() {
        require(_locked == 1, "reentrant");
        _locked = 2;
        _;
        _locked = 1;
    }

    modifier onlyEntryPoint() {
        require(entryPoint != address(0) && msg.sender == entryPoint, "only entryPoint");
        _;
    }

    constructor(IMLDSA _mldsa, address _entryPoint, address _pkAddr) {
        require(address(_mldsa) != address(0), "mldsa");
        bytes32 h = _pkAddr.codehash;
        require(_pkAddr.code.length > 0 && h != bytes32(0), "pk");
        mldsa = _mldsa;
        entryPoint = _entryPoint;
        pkAddr = _pkAddr;
        pkHash = h;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ---------------- ERC-4337 IAccount ----------------
    /// Validate a UserOperation signature using ML-DSA and prefund EntryPoint if needed.
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external override onlyEntryPoint returns (uint256 validationData) {
        address pk = pkAddr;
        if (pk.codehash != pkHash) return SIG_VALIDATION_FAILED;
        // The verifier reverts on a malformed signature (e.g. a short dummy one during gas estimation);
        // ERC-4337 wants SIG_VALIDATION_FAILED for that, not a revert.
        try mldsa.verify(abi.encodePacked(pk), abi.encodePacked(userOpHash), userOp.signature, "") returns (bool ok) {
            validationData = ok ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
        } catch {
            validationData = SIG_VALIDATION_FAILED;
        }

        if (missingAccountFunds > 0) {
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (paid); // EntryPoint checks its own balance; ignore return per ERC-4337 spec
        }
    }

    /// Execute a single call from the ERC-4337 EntryPoint (signature already verified in validateUserOp).
    function executeFromEntryPoint(address target, uint256 value, bytes calldata data)
        external
        onlyEntryPoint
        nonReentrant
        returns (bytes memory result)
    {
        require(target != address(0), "target");
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) _bubbleRevert(ret);
        emit ExecutedFromEntryPoint(target, value, data);
        return ret;
    }

    /// Execute a batch of calls from the ERC-4337 EntryPoint.
    function executeBatchFromEntryPoint(Call[] calldata calls)
        external
        onlyEntryPoint
        nonReentrant
        returns (bytes[] memory results)
    {
        require(calls.length > 0, "empty");
        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            require(calls[i].target != address(0), "target");
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) _bubbleRevert(ret);
            results[i] = ret;
        }
        emit ExecutedBatchFromEntryPoint(calls.length);
    }

    /// Rotate the ML-DSA key from the ERC-4337 EntryPoint (requires proof-of-possession from newPkAddr).
    function rotateKeyFromEntryPoint(address newPkAddr, bytes calldata newKeySig) external onlyEntryPoint nonReentrant {
        uint256 n = nonce++;
        _rotateKey(newPkAddr, n, newKeySig);
    }

    // ---------------- direct execution digests ----------------
    function execDigest(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 _nonce,
        uint64 deadline
    ) public view returns (bytes32) {
        return keccak256(abi.encode(
            "PQW-EXEC-v1",
            block.chainid,
            address(this),
            _nonce,
            deadline,
            target,
            value,
            keccak256(data)
        ));
    }

    function batchDigest(
        Call[] calldata calls,
        uint256 _nonce,
        uint64 deadline
    ) public view returns (bytes32) {
        bytes32[] memory callHashes = new bytes32[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            callHashes[i] = keccak256(abi.encode(calls[i].target, calls[i].value, keccak256(calls[i].data)));
        }
        return keccak256(abi.encode(
            "PQW-BATCH-v1",
            block.chainid,
            address(this),
            _nonce,
            deadline,
            keccak256(abi.encodePacked(callHashes))
        ));
    }

    function rotateDigest(
        address newPkAddr,
        uint256 _nonce,
        uint64 deadline
    ) public view returns (bytes32) {
        return keccak256(abi.encode(
            "PQW-ROTATE-v1",
            block.chainid,
            address(this),
            _nonce,
            deadline,
            newPkAddr
        ));
    }

    /// Proof-of-possession digest signed by newPkAddr to prove control of the new ML-DSA key.
    function rotatePoPDigest(address newPkAddr, uint256 _nonce) public view returns (bytes32) {
        return keccak256(abi.encode(
            "PQW-ROTATE-POP-v1",
            block.chainid,
            address(this),
            pkAddr,
            newPkAddr,
            _nonce
        ));
    }

    // ---------------- direct execution (no EntryPoint required) ----------------
    // A signed operation whose call reverts does not consume its nonce: anyone can submit it again until the
    // nonce moves or the deadline passes. Sign with a non-zero deadline; to cancel, execute another operation
    // (e.g. a zero-value call to the wallet itself) at the same nonce.
    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        uint64 deadline,
        bytes calldata sig
    ) external nonReentrant returns (bytes memory result) {
        require(target != address(0), "target");
        uint256 n = nonce;
        bytes32 digest = execDigest(target, value, data, n, deadline);
        _verifyAndConsume(digest, deadline, sig);

        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) _bubbleRevert(ret);
        emit Executed(n, target, value, data);
        return ret;
    }

    function executeBatch(
        Call[] calldata calls,
        uint64 deadline,
        bytes calldata sig
    ) external nonReentrant returns (bytes[] memory results) {
        require(calls.length > 0, "empty");
        uint256 n = nonce;
        bytes32 digest = batchDigest(calls, n, deadline);
        _verifyAndConsume(digest, deadline, sig);

        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            require(calls[i].target != address(0), "target");
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) _bubbleRevert(ret);
            results[i] = ret;
        }
        emit ExecutedBatch(n, calls.length);
    }

    /// Rotate the wallet's ML-DSA key: requires currentSig from pkAddr AND newKeySig (proof-of-possession) from newPkAddr.
    function rotateKey(
        address newPkAddr,
        uint64 deadline,
        bytes calldata currentSig,
        bytes calldata newKeySig
    ) external nonReentrant {
        uint256 n = nonce;
        bytes32 digest = rotateDigest(newPkAddr, n, deadline);
        _verifyAndConsume(digest, deadline, currentSig);
        _rotateKey(newPkAddr, n, newKeySig);
    }

    // ---------------- token receiver hooks ----------------
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 // ERC165
            || interfaceId == 0x150b7a02 // ERC721Receiver
            || interfaceId == 0x4e2312e0; // ERC1155Receiver
    }

    // ---------------- internals ----------------
    function _rotateKey(address newPkAddr, uint256 _nonce, bytes calldata newKeySig) internal {
        require(newPkAddr != pkAddr, "same pk");
        bytes32 newHash = newPkAddr.codehash;
        require(newPkAddr.code.length > 0 && newHash != bytes32(0), "pk");
        bytes32 popDigest = rotatePoPDigest(newPkAddr, _nonce);
        require(mldsa.verify(abi.encodePacked(newPkAddr), abi.encodePacked(popDigest), newKeySig, ""), "bad new sig");
        address oldPk = pkAddr;
        pkAddr = newPkAddr;
        pkHash = newHash;
        emit KeyRotated(oldPk, newPkAddr, newHash);
    }

    function _verifyAndConsume(bytes32 digest, uint64 deadline, bytes calldata sig) internal {
        require(deadline == 0 || block.timestamp <= deadline, "expired");
        address pk = pkAddr;
        require(pk.codehash == pkHash, "pk changed");
        require(mldsa.verify(abi.encodePacked(pk), abi.encodePacked(digest), sig, ""), "bad sig");
        nonce++;
    }

    function _bubbleRevert(bytes memory ret) internal pure {
        if (ret.length > 0) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        revert("call failed");
    }
}

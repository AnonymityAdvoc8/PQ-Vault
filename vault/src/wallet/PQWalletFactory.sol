// SPDX-License-Identifier: MIT
// PQWalletFactory: deterministic, idempotent CREATE2 factory for PQWallet (ERC-4337 initCode compatible).
pragma solidity ^0.8.25;

import {IMLDSA} from "../interfaces/IMLDSA.sol";
import {PQWallet} from "./PQWallet.sol";

contract PQWalletFactory {
    event WalletCreated(address indexed wallet, address indexed entryPoint, address indexed pkAddr, bytes32 salt);

    /// Idempotent CREATE2 deployment: returns existing wallet if already deployed at the predicted address.
    function createAccount(IMLDSA mldsa, address entryPoint, address pkAddr, bytes32 salt)
        external
        returns (PQWallet wallet)
    {
        address predicted = predictAddress(mldsa, entryPoint, pkAddr, salt);
        if (predicted.code.length > 0) {
            return PQWallet(payable(predicted));
        }
        wallet = new PQWallet{salt: salt}(mldsa, entryPoint, pkAddr);
        emit WalletCreated(address(wallet), entryPoint, pkAddr, salt);
    }

    function predictAddress(IMLDSA mldsa, address entryPoint, address pkAddr, bytes32 salt)
        public
        view
        returns (address)
    {
        bytes32 initCodeHash = keccak256(abi.encodePacked(
            type(PQWallet).creationCode,
            abi.encode(mldsa, entryPoint, pkAddr)
        ));
        return address(uint160(uint256(keccak256(abi.encodePacked(
            bytes1(0xff),
            address(this),
            salt,
            initCodeHash
        )))));
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

interface IMLDSA {
    function verify(
        bytes memory pk,
        bytes memory m,
        bytes memory signature,
        bytes memory ctx
    ) external view returns (bool);
}

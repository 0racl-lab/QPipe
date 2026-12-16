// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {QPipeRouter} from "../src/QPipeRouter.sol";

/// Deploys QPipeRouter through the standard deterministic deployment proxy
/// (0x4e59b44847b379578588920cA78FbF26c0B4956C), so it lands at the same address on every chain.
///
///   forge script script/Deploy.s.sol --rpc-url <chain RPC> --broadcast --account <keystore name>
///
/// Running it without --broadcast only prints the address. If the router is already there, nothing is sent.
contract Deploy is Script {
    bytes32 public constant SALT = keccak256("QPipeRouter v1");

    function predicted() public pure returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(QPipeRouter).creationCode));
    }

    function run() external returns (address router) {
        router = predicted();
        console.log("QPipeRouter address:", router);
        console.log("chain id:", block.chainid);
        if (router.code.length > 0) {
            console.log("already deployed on this chain");
            return router;
        }
        vm.startBroadcast();
        QPipeRouter deployed = new QPipeRouter{salt: SALT}();
        vm.stopBroadcast();
        require(address(deployed) == router, "unexpected address");
        console.log("deployed");
    }
}

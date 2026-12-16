// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QPipeRouter} from "../src/QPipeRouter.sol";
import {Deploy} from "../script/Deploy.s.sol";

contract DeployTest is Test {
    // runtime code of the deterministic deployment proxy (github.com/Arachnid/deterministic-deployment-proxy)
    bytes constant PROXY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    function test_DeploysAtThePredictedAddressOnAnyChain() public {
        vm.etch(CREATE2_FACTORY, PROXY_CODE);
        Deploy d = new Deploy();
        address expected = d.predicted();
        for (uint256 chainId = 1; chainId <= 2; chainId++) {
            uint256 snap = vm.snapshotState();
            vm.chainId(chainId == 1 ? 1 : 8453);
            (bool ok, bytes memory ret) = CREATE2_FACTORY.call(abi.encodePacked(d.SALT(), type(QPipeRouter).creationCode));
            assertTrue(ok);
            assertEq(address(bytes20(ret)), expected, "same address regardless of chain");
            assertGt(expected.code.length, 0);
            vm.revertToState(snap);
        }
    }

    function test_ScriptIsIdempotent() public {
        vm.etch(CREATE2_FACTORY, PROXY_CODE);
        Deploy d = new Deploy();
        address first = d.run();
        address second = d.run();     // already there: returns the same address, sends nothing
        assertEq(first, second);
        assertEq(first, d.predicted());
    }
}

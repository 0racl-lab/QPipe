// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title QPipeRouter
/// @notice Pays a QPipe order on an EVM chain and records which order the payment was for.
///
/// QPipe (a contract on Qubic) releases QU once a stablecoin payment is proven by Qubic's EvmLogRead
/// oracle. A plain ERC-20 Transfer log cannot show which order it pays, so an old or unrelated transfer
/// between the same addresses could be claimed. A payment made through this router emits, in one
/// transaction and in this order:
///   1. the token's own Transfer(payer, seller, amount)   (log k)
///   2. Paid(orderRef, payer, token, seller, amount)       (log k + 1)
/// QPipe checks both logs: the Transfer proves the money moved, Paid ties it to one order.
///
/// The router never holds funds: tokens go straight from the payer to the seller. It has no owner, no
/// admin, no fee and no upgrade path, and keeps no state. Deployed with CREATE2 so its address is the
/// same on every chain.
contract QPipeRouter {
    /// @param orderRef QPipe's reference for the reservation being paid (its authNonce).
    /// @param payer    msg.sender: the address the tokens came from.
    /// @param token    the ERC-20 that was paid.
    /// @param seller   the address that received the tokens.
    /// @param amount   the amount requested from the token (in the token's own units).
    event Paid(bytes32 indexed orderRef, address indexed payer, address indexed token, address seller, uint256 amount);

    error ZeroSeller();
    error ZeroAmount();
    error NotAContract();
    error TransferFailed();

    /// @notice Move `amount` of `token` from the caller to `seller` and record it as payment for `orderRef`.
    /// @dev The caller must have approved this router for at least `amount` of `token` beforehand.
    function pay(address token, address seller, uint256 amount, bytes32 orderRef) external {
        if (seller == address(0)) revert ZeroSeller();
        if (amount == 0) revert ZeroAmount();
        if (token.code.length == 0) revert NotAContract();

        // transferFrom(address,address,uint256). Tokens such as USDT return nothing, others return a bool.
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0x23b872dd, msg.sender, seller, amount));
        if (!ok || (ret.length != 0 && (ret.length != 32 || abi.decode(ret, (uint256)) != 1))) {
            revert TransferFailed();
        }

        emit Paid(orderRef, msg.sender, token, seller, amount);
    }
}

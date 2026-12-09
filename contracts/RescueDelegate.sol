// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal EIP-7702 delegate for a one-shot wallet rescue.
/// The compromised EOA delegates to this code; a trusted RESCUER (the clean,
/// gas-paying wallet) calls execute() in the SAME transaction that sets the
/// delegation, so assets leave atomically and the attacker never sees spendable ETH.
interface IERC20Min { function balanceOf(address) external view returns (uint256); function transfer(address, uint256) external returns (bool); }

contract RescueDelegate {
    struct Call { address to; uint256 value; bytes data; }

    address public immutable RESCUER;

    event Executed(uint256 index, address to, bool ok);

    constructor(address rescuer) { RESCUER = rescuer; }

    /// @dev Only the rescuer wallet (or the EOA itself) may drive this code.
    function execute(Call[] calldata calls, bool stopOnFail) external payable {
        require(msg.sender == RESCUER || msg.sender == address(this), "not rescuer");
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            emit Executed(i, calls[i].to, ok);
            if (!ok && stopOnFail) {
                assembly { revert(add(ret, 32), mload(ret)) }
            }
        }
    }

    /// @dev Sweep remaining native ETH to `to` (after gas is no longer needed).
    function sweepNative(address payable to) external {
        require(msg.sender == RESCUER || msg.sender == address(this), "not rescuer");
        to.transfer(address(this).balance);
    }

    /// @dev Sweep the full balance of an ERC-20 to `to`. Amount is read at execution time, which lets
    ///      a batch forward proceeds (e.g. a loan unwind refund) whose size is only known on-chain.
    function sweepToken(address token, address to) external {
        require(msg.sender == RESCUER || msg.sender == address(this), "not rescuer");
        uint256 bal = IERC20Min(token).balanceOf(address(this));
        if (bal != 0) require(IERC20Min(token).transfer(to, bal), "sweep failed");
    }

    receive() external payable {}
    fallback() external payable {}

    // ERC-721 / ERC-1155 receiver hooks (harmless; lets safe-transfers into the EOA keep working)
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) { return 0x150b7a02; }
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) { return 0xf23a6e61; }
    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata) external pure returns (bytes4) { return 0xbc197c81; }
}

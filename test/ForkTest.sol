// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev The few Foundry cheatcodes these tests use, declared here so that the repository needs no libraries.
interface Vm {
    struct Gas {
        uint64 gasLimit;
        uint64 gasTotalUsed;
        uint64 gasMemoryUsed;
        int64 gasRefunded;
        uint64 gasRemaining;
    }

    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory);
    function getEvmVersion() external view returns (string memory);
    function lastCallGas() external view returns (Gas memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function readFile(string calldata path) external view returns (string memory);
    function setEvmVersion(string calldata evm) external;
}

/// @dev Runs each test under the EVM rules of the configuration in use.
abstract contract ForkTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// The pinned solc compiles both profiles for Prague, so select the execution fork explicitly.
    modifier fork() {
        _selectFork();
        _;
    }

    function _selectFork() private {
        bytes memory config = bytes(vm.envOr("FOUNDRY_CONFIG", string("")));
        bytes memory suffix = "foundry.osaka.toml";
        bool osaka = config.length >= suffix.length;
        for (uint256 i; osaka && i < suffix.length; ++i) {
            osaka = config[config.length - suffix.length + i] == suffix[i];
        }
        string memory name = osaka ? "osaka" : "prague";
        vm.setEvmVersion(name);
        require(keccak256(bytes(vm.getEvmVersion())) == keccak256(bytes(name)), "wrong EVM");
    }
}

# ChainShield Blockchain Attestation (On-Demand Local Hardhat)

To keep RAM usage low on an 8 GB workstation, Hardhat is **not** installed or left running automatically.
ChainShield's backend verifies SHA-256 digests and provides a tamper-evident local fallback mode when no local Hardhat RPC (`http://127.0.0.1:8545`) is active.

To run the Solidity contract tests or local node on demand:

```powershell
cd "d:\Chainshield Project\blockchain"
npm install
npx hardhat test
```

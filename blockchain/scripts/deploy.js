const hre = require("hardhat");

async function main() {
  const Factory = await hre.ethers.getContractFactory("ChainShieldAttestation");
  const contract = await Factory.deploy();
  await contract.waitForDeployment();
  console.log("ChainShieldAttestation deployed to:", await contract.getAddress());
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

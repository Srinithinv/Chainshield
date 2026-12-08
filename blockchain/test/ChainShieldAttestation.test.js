const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("ChainShieldAttestation", function () {
  it("registers and verifies minimal digest while rejecting duplicates and unauthorized callers", async function () {
    const [owner, outsider] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("ChainShieldAttestation");
    const contract = await Factory.deploy();

    const digest = ethers.keccak256(ethers.toUtf8Bytes("canonical-report-payload"));

    await expect(
      contract.connect(outsider).registerAttestation(digest, "scan-1", "1.0")
    ).to.be.revertedWithCustomError(contract, "Unauthorized");

    await expect(contract.registerAttestation(digest, "scan-1", "1.0"))
      .to.emit(contract, "AttestationRegistered");

    const [exists, assessmentId, schemaVersion] = await contract.verifyAttestation(digest);
    expect(exists).to.equal(true);
    expect(assessmentId).to.equal("scan-1");
    expect(schemaVersion).to.equal("1.0");

    await expect(
      contract.registerAttestation(digest, "scan-1", "1.0")
    ).to.be.revertedWithCustomError(contract, "AlreadyAttested");
  });
});

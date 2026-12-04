const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture } = require("@nomicfoundation/hardhat-toolbox/network-helpers");
const { anyValue } = require("@nomicfoundation/hardhat-chai-matchers/withArgs");

// SHA-256 calculé off-chain (ici avec ethers, côté test)
const hashOf = (text) => ethers.sha256(ethers.toUtf8Bytes(text));

describe("ProofOfExistence", function () {
  async function deployFixture() {
    const [owner, other] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("ProofOfExistence");
    const contract = await Factory.deploy();
    await contract.waitForDeployment();
    return { contract, owner, other };
  }

  const DOC = hashOf("Mon document original");

  it("1. enregistre un nouveau hash et émet l'événement", async () => {
    const { contract, owner } = await loadFixture(deployFixture);
    await expect(contract.registerProof(DOC, "AUTHOR_001"))
      .to.emit(contract, "ProofRegistered")
      .withArgs(DOC, owner.address, "AUTHOR_001", anyValue);
    expect(await contract.totalProofs()).to.equal(1n);
  });

  it("2. vérifie un hash existant", async () => {
    const { contract } = await loadFixture(deployFixture);
    await contract.registerProof(DOC, "AUTHOR_001");
    expect(await contract.proofExists(DOC)).to.equal(true);
    const proof = await contract.verifyProof(DOC);
    expect(proof.authorId).to.equal("AUTHOR_001");
  });

  it("3. refuse un hash déjà enregistré", async () => {
    const { contract, owner, other } = await loadFixture(deployFixture);
    await contract.registerProof(DOC, "AUTHOR_001");
    await expect(contract.connect(other).registerProof(DOC, "AUTHOR_002"))
      .to.be.revertedWithCustomError(contract, "AlreadyRegistered")
      .withArgs(DOC, owner.address, anyValue);
    expect((await contract.verifyProof(DOC)).authorId).to.equal("AUTHOR_001");
    expect(await contract.totalProofs()).to.equal(1n);
  });

  it("4. signale un hash inexistant", async () => {
    const { contract } = await loadFixture(deployFixture);
    const unknown = hashOf("document jamais enregistré");
    expect(await contract.proofExists(unknown)).to.equal(false);
    await expect(contract.verifyProof(unknown))
      .to.be.revertedWithCustomError(contract, "ProofNotFound")
      .withArgs(unknown);
  });

  it("5. le timestamp correspond à celui du bloc de la transaction", async () => {
    const { contract } = await loadFixture(deployFixture);
    const tx = await contract.registerProof(DOC, "AUTHOR_001");
    const receipt = await tx.wait();
    const block = await ethers.provider.getBlock(receipt.blockNumber);
    const proof = await contract.verifyProof(DOC);
    expect(proof.timestamp).to.equal(BigInt(block.timestamp));
    expect(proof.timestamp).to.be.greaterThan(0n);
  });

  it("6. enregistre l'adresse Ethereum de l'enregistreur", async () => {
    const { contract, other } = await loadFixture(deployFixture);
    await contract.connect(other).registerProof(DOC, "AUTHOR_001");
    expect((await contract.verifyProof(DOC)).owner).to.equal(other.address);
  });

  it("7. conserve l'identifiant de l'auteur", async () => {
    const { contract } = await loadFixture(deployFixture);
    await contract.registerProof(DOC, "AUTHOR_042");
    expect((await contract.verifyProof(DOC)).authorId).to.equal("AUTHOR_042");
  });

  describe("8. données invalides", () => {
    it("refuse un hash nul", async () => {
      const { contract } = await loadFixture(deployFixture);
      await expect(contract.registerProof(ethers.ZeroHash, "AUTHOR_001"))
        .to.be.revertedWithCustomError(contract, "EmptyHash");
    });

    it("refuse un identifiant d'auteur vide", async () => {
      const { contract } = await loadFixture(deployFixture);
      await expect(contract.registerProof(DOC, ""))
        .to.be.revertedWithCustomError(contract, "EmptyAuthorId");
    });

    it("refuse un identifiant d'auteur trop long", async () => {
      const { contract } = await loadFixture(deployFixture);
      await expect(contract.registerProof(DOC, "A".repeat(65)))
        .to.be.revertedWithCustomError(contract, "AuthorIdTooLong")
        .withArgs(65n, 64n);
    });

    it("accepte un identifiant de 64 caractères (limite)", async () => {
      const { contract } = await loadFixture(deployFixture);
      await expect(contract.registerProof(DOC, "A".repeat(64))).to.not.be.reverted;
    });

    it("rejette un hash qui n'a pas 32 octets (avant même l'envoi)", async () => {
      const { contract } = await loadFixture(deployFixture);
      await expect(contract.registerProof("0x1234", "AUTHOR_001")).to.be.rejected;
    });
  });

  it("D. l'historique est consultable via les événements", async () => {
    const { contract, owner } = await loadFixture(deployFixture);
    await contract.registerProof(hashOf("doc A"), "AUTHOR_001");
    await contract.registerProof(hashOf("doc B"), "AUTHOR_001");
    const events = await contract.queryFilter(
      contract.filters.ProofRegistered(null, owner.address)
    );
    expect(events.length).to.equal(2);
    expect(events[0].args.authorId).to.equal("AUTHOR_001");
  });
});

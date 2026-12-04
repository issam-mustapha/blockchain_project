const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const Factory = await hre.ethers.getContractFactory("ProofOfExistence");
  const contract = await Factory.deploy();
  await contract.waitForDeployment();
  const address = await contract.getAddress();
  console.log("ProofOfExistence déployé à :", address);

  // Exporte adresse + ABI pour le client Python
  const artifact = await hre.artifacts.readArtifact("ProofOfExistence");
  const out = path.join(__dirname, "..", "python", "contract_info.json");
  fs.writeFileSync(out, JSON.stringify({ address, abi: artifact.abi }, null, 2));
  console.log("Adresse et ABI exportées vers", out);
}

main().catch((e) => { console.error(e); process.exitCode = 1; });

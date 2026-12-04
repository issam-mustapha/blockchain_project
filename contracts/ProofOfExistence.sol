// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title  ProofOfExistence
 * @notice Registre de preuves d'antériorité : enregistre l'empreinte SHA-256
 *         d'un document, l'adresse de l'enregistreur et la date du bloc.
 * @dev    Aucun document, clé ou certificat n'est stocké on-chain.
 *         Le contrat est autonome : il ne dépend d'aucun module PKI.
 *         Il n'a ni propriétaire, ni fonction de modification/suppression :
 *         une preuve enregistrée est définitive.
 */
contract ProofOfExistence {
    // ───────────────────────── Constantes ─────────────────────────

    /// @notice Longueur maximale (en octets) de l'identifiant d'auteur.
    uint256 public constant MAX_AUTHOR_ID_LENGTH = 64;

    // ───────────────────────── Données ────────────────────────────

    /// @dev Une preuve. `timestamp == 0` signifie "n'existe pas".
    struct Proof {
        string authorId;   // identifiant déclaratif de l'auteur (ex. AUTHOR_001)
        address owner;     // adresse Ethereum ayant enregistré (msg.sender)
        uint256 timestamp; // block.timestamp de la transaction
    }

    /// @dev hash du document => preuve
    mapping(bytes32 => Proof) private proofs;

    /// @notice Nombre total de preuves enregistrées.
    uint256 public totalProofs;

    // ───────────────────────── Événements ─────────────────────────

    /// @notice Émis à chaque enregistrement. Sert de journal d'historique.
    event ProofRegistered(
        bytes32 indexed documentHash,
        address indexed owner,
        string authorId,
        uint256 timestamp
    );

    // ───────────────────────── Erreurs ────────────────────────────

    error EmptyHash();
    error EmptyAuthorId();
    error AuthorIdTooLong(uint256 length, uint256 maxLength);
    error AlreadyRegistered(bytes32 documentHash, address owner, uint256 timestamp);
    error ProofNotFound(bytes32 documentHash);

    // ───────────────────────── Écriture ───────────────────────────

    /**
     * @notice Enregistre la preuve d'existence d'un document.
     * @param documentHash SHA-256 du document (calculé off-chain), 32 octets.
     * @param authorId     Identifiant de l'auteur (1 à 64 octets).
     */
    function registerProof(bytes32 documentHash, string calldata authorId) external {
        // 1. Validation des entrées
        if (documentHash == bytes32(0)) revert EmptyHash();

        uint256 len = bytes(authorId).length;
        if (len == 0) revert EmptyAuthorId();
        if (len > MAX_AUTHOR_ID_LENGTH) revert AuthorIdTooLong(len, MAX_AUTHOR_ID_LENGTH);

        // 2. Protection contre les doublons
        Proof storage existing = proofs[documentHash];
        if (existing.timestamp != 0) {
            revert AlreadyRegistered(documentHash, existing.owner, existing.timestamp);
        }

        // 3. Enregistrement (owner et date ne sont PAS fournis par l'utilisateur)
        proofs[documentHash] = Proof({
            authorId: authorId,
            owner: msg.sender,
            timestamp: block.timestamp
        });
        totalProofs += 1;

        // 4. Événement de confirmation
        emit ProofRegistered(documentHash, msg.sender, authorId, block.timestamp);
    }

    // ───────────────────────── Lecture (gratuite) ─────────────────

    /**
     * @notice Récupère la preuve associée à un hash.
     * @dev    Revert avec ProofNotFound si le hash n'a jamais été enregistré.
     */
    function verifyProof(bytes32 documentHash)
        external
        view
        returns (string memory authorId, address owner, uint256 timestamp)
    {
        Proof storage p = proofs[documentHash];
        if (p.timestamp == 0) revert ProofNotFound(documentHash);
        return (p.authorId, p.owner, p.timestamp);
    }

    /// @notice Test rapide d'existence, sans revert.
    function proofExists(bytes32 documentHash) external view returns (bool) {
        return proofs[documentHash].timestamp != 0;
    }
}

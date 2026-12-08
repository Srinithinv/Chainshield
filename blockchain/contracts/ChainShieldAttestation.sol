// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title ChainShieldAttestation
 * @notice Stores minimal tamper-evident SHA-256 report digests off-chain reports.
 *         Never store secrets, source code, SBOMs, or vulnerability details on-chain.
 */
contract ChainShieldAttestation {
    struct AttestationRecord {
        bool exists;
        string assessmentId;
        string schemaVersion;
        uint256 timestamp;
        address attester;
    }

    address public owner;
    mapping(address => bool) public authorizedAttesters;
    mapping(bytes32 => AttestationRecord) private records;

    error Unauthorized();
    error InvalidDigest();
    error InvalidAssessmentId();
    error AlreadyAttested(bytes32 digest);

    event AttesterUpdated(address indexed attester, bool allowed);
    event AttestationRegistered(
        bytes32 indexed digest,
        string assessmentId,
        string schemaVersion,
        uint256 timestamp,
        address indexed attester
    );

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyAttester() {
        if (!authorizedAttesters[msg.sender]) revert Unauthorized();
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedAttesters[msg.sender] = true;
        emit AttesterUpdated(msg.sender, true);
    }

    function setAttester(address attester, bool allowed) external onlyOwner {
        authorizedAttesters[attester] = allowed;
        emit AttesterUpdated(attester, allowed);
    }

    function registerAttestation(
        bytes32 digest,
        string calldata assessmentId,
        string calldata schemaVersion
    ) external onlyAttester {
        if (digest == bytes32(0)) revert InvalidDigest();
        if (bytes(assessmentId).length == 0) revert InvalidAssessmentId();
        if (records[digest].exists) revert AlreadyAttested(digest);

        records[digest] = AttestationRecord({
            exists: true,
            assessmentId: assessmentId,
            schemaVersion: schemaVersion,
            timestamp: block.timestamp,
            attester: msg.sender
        });

        emit AttestationRegistered(
            digest,
            assessmentId,
            schemaVersion,
            block.timestamp,
            msg.sender
        );
    }

    function verifyAttestation(bytes32 digest)
        external
        view
        returns (
            bool exists,
            string memory assessmentId,
            string memory schemaVersion,
            uint256 timestamp,
            address attester
        )
    {
        AttestationRecord storage rec = records[digest];
        return (
            rec.exists,
            rec.assessmentId,
            rec.schemaVersion,
            rec.timestamp,
            rec.attester
        );
    }
}

// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/**
 * @title PTVSClaimInjectorV2
 * @author Aurelio Tamarit Blay — PropTrust Association (Zug, CH)
 * @notice Normative On-Chain Oracle & Physical-State Risk Engine for PTVS v2.0 (RFC-004 to RFC-007).
 * @dev Bridges Google Cloud Confidential Space (AMD SEV-SNP / KMS HSM) attestations with ERC-3643 RWA tokens.
 */
contract PTVSClaimInjectorV2 is AccessControl {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    bytes32 public constant GOVERNANCE_ROLE = keccak256("GOVERNANCE_ROLE");
    bytes32 public constant TEE_ORACLE_SIGNER_ROLE = keccak256("TEE_ORACLE_SIGNER_ROLE");

    uint16 public constant MAX_BPS = 10000; // 100.00%
    uint16 public constant MIN_SAFE_THRESHOLD_BPS = 6000; // 60.00%
    uint16 public constant MAX_SAFE_THRESHOLD_BPS = 8500; // 85.00%
    uint256 public constant THRESHOLD_TIMELOCK = 7 days;

    uint16 public criticalIntegrityThresholdBps = 7500; // 75.00% minimum physical integrity
    uint16 public pendingThresholdBps;
    uint64 public thresholdChangeEffectiveAt;

    enum AssetLifecycleState {
        HOLLOW_UNVERIFIED,   // RFC-003: Token minted but locked pending QFER
        ACTIVE_VERIFIED,     // Physical & legal integrity verified
        DEGRADED_HAIRCUT,    // Ifis < threshold: dynamic collateral haircut enforced
        FROZEN_REMEDIATION   // Severe physical anomaly: transfers/pledges suspended
    }

    struct PhysicalStateRecord {
        bytes32 qferRootHash;           // SHA-256 root of the QFER dossier
        bytes32 teeEnclaveMeasurement;  // AMD SEV-SNP / Intel TDX container image digest
        bytes32 zkSolvencyNullifier;    // RFC-006: ZK-SNARK proof commitment (no PII exposed)
        uint16 integrityIndexBps;       // RFC-007: Ifis (0 to 10000 bps)
        uint16 dynamicHaircutBps;       // RFC-007: Automated Basel III collateral haircut
        uint64 lastTelemetrySync;       // Timestamp of last InSAR / Edge-AI attestation
        uint8 completedMilestones;      // Parametric escrow milestone counter
        AssetLifecycleState state;
    }

    /// @notice Maps an ERC-3643 token address (or asset ID) to its live physical state
    mapping(address => PhysicalStateRecord) private _assetStates;

    /// @notice Replay protection nonce per asset
    mapping(address => uint256) public assetNonces;

    /// @notice Registry of approved TEE enclave measurements (L-01)
    mapping(bytes32 => bool) public approvedEnclaveMeasurements;

    event QFERStateInjected(
        address indexed rwaToken,
        bytes32 indexed qferRootHash,
        uint16 integrityIndexBps,
        uint16 dynamicHaircutBps,
        AssetLifecycleState newState,
        uint256 nonce
    );

    event ZKSolvencyProofRecorded(
        address indexed rwaToken,
        bytes32 indexed zkSolvencyNullifier,
        uint64 timestamp
    );

    event EscrowMilestoneUnlocked(
        address indexed rwaToken,
        uint8 milestoneId,
        bytes32 evidenceHash
    );

    event ThresholdChangeProposed(
        uint16 newThresholdBps,
        uint64 effectiveAt
    );

    event ThresholdChangeApplied(
        uint16 oldThresholdBps,
        uint16 newThresholdBps
    );

    event ThresholdChangeCancelled(
        uint16 cancelledThresholdBps
    );

    event EnclaveMeasurementUpdated(
        bytes32 indexed measurement,
        bool approved
    );

    error InvalidTEEAttestationSignature();
    error InvalidIntegrityScore();
    error UnapprovedEnclaveMeasurement();
    error NonSequentialMilestone(uint8 currentCompleted, uint8 attemptedMilestone);
    error ThresholdOutOfBounds(uint16 attemptedBps);
    error ThresholdTimelockNotReady(uint64 currentTimestamp, uint64 effectiveAt);
    error NoPendingThresholdChange();
    error ZeroAddressNotAllowed();

    constructor(address initialAdmin, address kmsHsmOracleAddress) {
        if (initialAdmin == address(0) || kmsHsmOracleAddress == address(0)) {
            revert ZeroAddressNotAllowed();
        }
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
        _grantRole(GOVERNANCE_ROLE, initialAdmin);
        _grantRole(TEE_ORACLE_SIGNER_ROLE, kmsHsmOracleAddress);
    }

    /**
     * @notice Approves or revokes a TEE enclave measurement digest.
     */
    function setApprovedEnclaveMeasurement(
        bytes32 measurement,
        bool approved
    ) external onlyRole(GOVERNANCE_ROLE) {
        approvedEnclaveMeasurements[measurement] = approved;
        emit EnclaveMeasurementUpdated(measurement, approved);
    }

    /**
     * @notice Proposes a new critical integrity threshold subject to a 7-day timelock.
     */
    function proposeThresholdChange(
        uint16 newThresholdBps
    ) external onlyRole(GOVERNANCE_ROLE) {
        if (newThresholdBps < MIN_SAFE_THRESHOLD_BPS || newThresholdBps > MAX_SAFE_THRESHOLD_BPS) {
            revert ThresholdOutOfBounds(newThresholdBps);
        }
        pendingThresholdBps = newThresholdBps;
        thresholdChangeEffectiveAt = uint64(block.timestamp + THRESHOLD_TIMELOCK);
        emit ThresholdChangeProposed(newThresholdBps, thresholdChangeEffectiveAt);
    }

    /**
     * @notice Applies a previously proposed threshold change once the timelock has elapsed.
     */
    function applyThresholdChange() external {
        uint64 effectiveAt = thresholdChangeEffectiveAt;
        if (effectiveAt == 0) revert NoPendingThresholdChange();
        if (block.timestamp < effectiveAt) {
            revert ThresholdTimelockNotReady(uint64(block.timestamp), effectiveAt);
        }

        uint16 oldThreshold = criticalIntegrityThresholdBps;
        uint16 nextThreshold = pendingThresholdBps;

        criticalIntegrityThresholdBps = nextThreshold;
        pendingThresholdBps = 0;
        thresholdChangeEffectiveAt = 0;

        emit ThresholdChangeApplied(oldThreshold, nextThreshold);
    }

    /**
     * @notice Cancels a pending threshold change proposal.
     */
    function cancelThresholdChange() external onlyRole(GOVERNANCE_ROLE) {
        if (thresholdChangeEffectiveAt == 0) revert NoPendingThresholdChange();
        uint16 cancelled = pendingThresholdBps;
        pendingThresholdBps = 0;
        thresholdChangeEffectiveAt = 0;
        emit ThresholdChangeCancelled(cancelled);
    }

    /**
     * @notice Injects a hardware-attested QFER state update from Google Cloud Confidential Space.
     */
    function injectPhysicalState(
        address rwaToken,
        bytes32 qferRootHash,
        bytes32 teeEnclaveMeasurement,
        bytes32 zkSolvencyNullifier,
        uint16 integrityIndexBps,
        uint8 milestoneId,
        bytes calldata hsmSignature
    ) external {
        if (rwaToken == address(0)) revert ZeroAddressNotAllowed();
        if (integrityIndexBps > MAX_BPS) revert InvalidIntegrityScore();
        if (!approvedEnclaveMeasurements[teeEnclaveMeasurement]) {
            revert UnapprovedEnclaveMeasurement();
        }

        uint256 currentNonce = assetNonces[rwaToken];

        bytes32 digest = keccak256(
            abi.encodePacked(
                block.chainid,
                address(this),
                rwaToken,
                qferRootHash,
                teeEnclaveMeasurement,
                zkSolvencyNullifier,
                integrityIndexBps,
                milestoneId,
                currentNonce
            )
        ).toEthSignedMessageHash();

        address recoveredSigner = digest.recover(hsmSignature);
        if (!hasRole(TEE_ORACLE_SIGNER_ROLE, recoveredSigner)) {
            revert InvalidTEEAttestationSignature();
        }

        PhysicalStateRecord storage record = _assetStates[rwaToken];

        // Enforce sequential milestone progression when a milestone > current is presented
        if (milestoneId > record.completedMilestones) {
            if (milestoneId != record.completedMilestones + 1) {
                revert NonSequentialMilestone(record.completedMilestones, milestoneId);
            }
            record.completedMilestones = milestoneId;
            emit EscrowMilestoneUnlocked(rwaToken, milestoneId, qferRootHash);
        }

        assetNonces[rwaToken] = currentNonce + 1;

        (AssetLifecycleState computedState, uint16 computedHaircut) = _evaluateRiskParameters(
            integrityIndexBps
        );

        record.qferRootHash = qferRootHash;
        record.teeEnclaveMeasurement = teeEnclaveMeasurement;
        record.zkSolvencyNullifier = zkSolvencyNullifier;
        record.integrityIndexBps = integrityIndexBps;
        record.dynamicHaircutBps = computedHaircut;
        record.lastTelemetrySync = uint64(block.timestamp);
        record.state = computedState;

        if (zkSolvencyNullifier != bytes32(0)) {
            emit ZKSolvencyProofRecorded(rwaToken, zkSolvencyNullifier, uint64(block.timestamp));
        }

        emit QFERStateInjected(
            rwaToken,
            qferRootHash,
            integrityIndexBps,
            computedHaircut,
            computedState,
            currentNonce
        );
    }

    /**
     * @notice Deterministic Basel III / MiCA risk engine computing dynamic collateral haircuts.
     */
    function _evaluateRiskParameters(
        uint16 integrityIndexBps
    ) internal view returns (AssetLifecycleState state, uint16 haircutBps) {
        uint256 threshold = criticalIntegrityThresholdBps;
        uint256 score = integrityIndexBps;

        if (score >= 9500) {
            return (AssetLifecycleState.ACTIVE_VERIFIED, 150); // Prime condition: 1.50% base haircut
        } else if (score >= threshold) {
            uint256 degradation = 9500 - score;
            uint256 haircut = 150 + degradation;
            return (
                AssetLifecycleState.ACTIVE_VERIFIED,
                haircut > MAX_BPS ? MAX_BPS : uint16(haircut)
            );
        } else if (score >= 5000) {
            uint256 penalty = (threshold - score) * 2;
            uint256 haircut = 2500 + penalty;
            return (
                AssetLifecycleState.DEGRADED_HAIRCUT,
                haircut > MAX_BPS ? MAX_BPS : uint16(haircut)
            );
        } else {
            return (AssetLifecycleState.FROZEN_REMEDIATION, MAX_BPS); // Critical hazard: 100% haircut & freeze
        }
    }

    /**
     * @notice Strict compliance check: true only when asset is in ACTIVE_VERIFIED state.
     */
    function isAssetFullyCompliant(address rwaToken) external view returns (bool) {
        return _assetStates[rwaToken].state == AssetLifecycleState.ACTIVE_VERIFIED;
    }

    /**
     * @notice Transferability check allowing ACTIVE_VERIFIED and DEGRADED_HAIRCUT (with haircut).
     */
    function isAssetTransferable(address rwaToken) external view returns (bool) {
        AssetLifecycleState currentState = _assetStates[rwaToken].state;
        return (
            currentState == AssetLifecycleState.ACTIVE_VERIFIED ||
            currentState == AssetLifecycleState.DEGRADED_HAIRCUT
        );
    }

    /**
     * @notice Backward-compatible view hook; callers should also inspect dynamicHaircutBps.
     */
    function isAssetCompliantAndActive(address rwaToken) external view returns (bool) {
        AssetLifecycleState currentState = _assetStates[rwaToken].state;
        return (
            currentState == AssetLifecycleState.ACTIVE_VERIFIED ||
            currentState == AssetLifecycleState.DEGRADED_HAIRCUT
        );
    }

    function getPhysicalState(address rwaToken) external view returns (PhysicalStateRecord memory) {
        return _assetStates[rwaToken];
    }
}

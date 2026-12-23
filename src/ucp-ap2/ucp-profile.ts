import type { JsonObject } from "../domain.js";
import { isSha256Digest, sha256Bytes } from "../canonical.js";
import { parseStrictJsonObject } from "../strict-json.js";
import type {
  InteropIssue,
  InteropVerification,
  UcpProfileSnapshot,
  VerifiedUcpProfile,
  VerifyUcpProfileOptions,
} from "./types.js";
import { ucpEvidenceProfile } from "./profile.js";
import { UcpAp2ParseError } from "./parse-error.js";
import {
  extractCapabilityEntries,
  hasVersionEntry,
} from "./ucp-profile-helpers.js";
import {
  eligibilityIssue,
  finish,
  isObject,
  parseHttpsUrl,
  parseTimestampMillis,
  requireJsonObject,
  strictUtf8,
  upstreamIssue,
} from "./primitives.js";

/**
 * UCP profile snapshot verification. The adapter pins the exact UCP REST
 * shopping service declaration, the pinned checkout capability version, and
 * the AP2 Mandates extension version for the UCP release the caller names.
 */

export function verifyUcpProfileSnapshot(
  snapshot: UcpProfileSnapshot,
  options: VerifyUcpProfileOptions,
): InteropVerification<VerifiedUcpProfile> {
  const issues: InteropIssue[] = [];
  const pinned = ucpEvidenceProfile(options.ucpVersion);
  if (pinned === undefined) {
    return finish<VerifiedUcpProfile>(null, [upstreamIssue(
      "UCP_VERSION_UNSUPPORTED",
      "options.ucpVersion",
      "The requested UCP version has no pinned evidence profile",
    )]);
  }
  let profile: JsonObject;
  try {
    parseHttpsUrl(snapshot.profileUrl, "profileUrl");
    const capturedAt = parseTimestampMillis(snapshot.capturedAt, "capturedAt");
    const validUntil = parseTimestampMillis(snapshot.validUntil, "validUntil");
    const asOf = parseTimestampMillis(options.asOf, "asOf");
    if (capturedAt > validUntil) {
      issues.push(upstreamIssue(
        "UCP_PROFILE_WINDOW_INVALID",
        "profile",
        "Profile capture time is after its validity limit",
      ));
    }
    if (asOf > validUntil) {
      issues.push(eligibilityIssue(
        "UCP_PROFILE_SNAPSHOT_STALE",
        "profile",
        "Pinned UCP profile snapshot is stale",
      ));
    }
    profile = parseStrictJsonObject(strictUtf8(snapshot.profileBytes));
  } catch (error) {
    issues.push(upstreamIssue(
      "UCP_PROFILE_INVALID",
      "profile",
      error instanceof Error ? error.message : "Invalid UCP profile snapshot",
    ));
    return finish<VerifiedUcpProfile>(null, issues);
  }

  const actualDigest = sha256Bytes(snapshot.profileBytes);
  if (!isSha256Digest(snapshot.profileDigest) || snapshot.profileDigest !== actualDigest) {
    issues.push(upstreamIssue(
      "UCP_PROFILE_DIGEST_MISMATCH",
      "profileDigest",
      "Declared UCP profile digest does not match the exact captured bytes",
    ));
  }
  if (!isSha256Digest(options.expectedProfileDigest) || actualDigest !== options.expectedProfileDigest) {
    issues.push(eligibilityIssue(
      "UCP_PROFILE_PIN_MISMATCH",
      "profileDigest",
      "Captured UCP profile does not match the caller-owned digest pin",
    ));
  }
  if (snapshot.ap2Version !== pinned.ap2Version) {
    issues.push(upstreamIssue(
      "AP2_VERSION_UNSUPPORTED",
      "ap2Version",
      "Only the AP2 v0.2.0 evidence profile is supported",
    ));
  }

  try {
    const ucp = requireJsonObject(profile.ucp, "profile.ucp");
    if (ucp.version !== pinned.ucpVersion) {
      issues.push(upstreamIssue(
        "UCP_VERSION_UNSUPPORTED",
        "profile.ucp.version",
        `UCP profile version is not the pinned ${pinned.ucpVersion} version`,
      ));
    }
    const services = requireJsonObject(ucp.services, "profile.ucp.services");
    const shopping = services[pinned.ucpService];
    if (!Array.isArray(shopping)) {
      throw new UcpAp2ParseError("Missing UCP shopping service");
    }
    const restService = shopping.some((entry) => {
      if (!isObject(entry)) return false;
      return (
        entry.transport === pinned.ucpTransport &&
        entry.version === pinned.ucpVersion
      );
    });
    if (!restService) {
      issues.push(upstreamIssue(
        "UCP_REST_PROFILE_MISSING",
        "profile.ucp.services",
        "Pinned UCP REST shopping service declaration is missing",
      ));
    }

    const capabilities = requireJsonObject(ucp.capabilities, "profile.ucp.capabilities");
    const checkoutEntries = extractCapabilityEntries(
      capabilities,
      pinned.checkoutCapability,
      `profile.ucp.capabilities.${pinned.checkoutCapability}`,
    );
    if (!hasVersionEntry(checkoutEntries, pinned.ucpVersion)) {
      issues.push(upstreamIssue(
        "UCP_CHECKOUT_VERSION_UNSUPPORTED",
        "profile.ucp.capabilities",
        `Checkout capability is not pinned to UCP ${pinned.ucpVersion}`,
      ));
    }
    const ap2Entries = extractCapabilityEntries(
      capabilities,
      pinned.ap2Extension,
      `profile.ucp.capabilities.${pinned.ap2Extension}`,
    );
    if (!hasVersionEntry(ap2Entries, pinned.ucpVersion)) {
      issues.push(upstreamIssue(
        "UCP_AP2_EXTENSION_VERSION_UNSUPPORTED",
        "profile.ucp.capabilities",
        `AP2 Mandates extension is not pinned to UCP ${pinned.ucpVersion}`,
      ));
    }
  } catch (error) {
    issues.push(upstreamIssue(
      "UCP_PROFILE_SHAPE_INVALID",
      "profile",
      error instanceof Error ? error.message : "Invalid UCP profile structure",
    ));
  }

  const value: VerifiedUcpProfile = Object.freeze({
    profileId: pinned.id,
    profileDigest: actualDigest,
    profileUrl: snapshot.profileUrl,
    ucpVersion: pinned.ucpVersion,
    transport: pinned.ucpTransport,
    ap2Version: pinned.ap2Version,
    profile,
    authorizesNativeRole: false,
  });
  return finish(value, issues);
}

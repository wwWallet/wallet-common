import { ClaimMetadataEntry, ClaimDisplayEntry } from '../schemas/SdJwtVcTypeMetadataSchema';
import { CredentialMetadataSchema, type OpenIdClaim } from '../schemas';

/**
 * Converts SD-JWT VC type-metadata claims to OpenID4VCI claims.
 * - display[].label -> display[].name
 * - preserves mandatory if present
 * - removes undefined fields
 *
 * Pass `result.credentialMetadata.claims` after successfully resolving the VCT
 * with `getSdJwtVcMetadata()`. Its `consolidateClaims()` step merges compatible
 * entries with identical paths. This converter rejects any remaining duplicates.
 *
 * @throws ZodError for duplicate paths or conflicting OpenID4VCI selectors.
 */
export function convertSdjwtvcToOpenid4vciClaims(
	claims?: ClaimMetadataEntry[] | null,
): OpenIdClaim[] | undefined {
	if (!claims?.length) return undefined;

	const converted = claims.map<OpenIdClaim>((claim) => {
		const seen = new Set<string>();
		const display = (claim.display ?? [])
			.filter(
				(d): d is ClaimDisplayEntry =>
					typeof d?.locale === 'string' &&
					d.locale.trim() !== '' &&
					typeof d?.label === 'string' &&
					d.label.trim() !== '',
			)
			.map((d) => ({
				locale: d.locale.trim(),
				name: d.label.trim(),
			}))
			.filter(({ locale }) => {
				const key = locale.toLowerCase();
				if (seen.has(key)) return false;
				seen.add(key);
				return true;
			});

		// Only include mandatory if explicitly present (true OR false)
		const hasMandatory = Object.prototype.hasOwnProperty.call(claim, 'mandatory');

		const result: any = {
			path: claim.path,
			...(display.length > 0 ? { display } : {}),
			...(hasMandatory ? { mandatory: claim.mandatory } : {}),
		};

		return result as OpenIdClaim;
	});

	return CredentialMetadataSchema.parse({ claims: converted }).claims;
}

export default convertSdjwtvcToOpenid4vciClaims;

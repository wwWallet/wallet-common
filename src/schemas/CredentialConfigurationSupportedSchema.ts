import { z } from 'zod';
import { VerifiableCredentialFormat } from '../types';
import { sanitizeClaimSvgIds, SvgId, SvgTemplateEntry } from './SdJwtVcTypeMetadataSchema';
import { OpenidDisplayArray } from './OpenidDisplayArray';

const OpenidSvgTemplateEntry = SvgTemplateEntry.omit({ 'uri#integrity': true });

const attackPotentialResistanceValues = [
	'iso_18045_high',
	'iso_18045_moderate',
	'iso_18045_enhanced-basic',
	'iso_18045_basic',
] as const;

const KeyAttestationsRequiredSchema = z.object({
	key_storage: z.array(z.enum(attackPotentialResistanceValues)).min(1).optional(),
	user_authentication: z.array(z.enum(attackPotentialResistanceValues)).min(1).optional(),
});

const ProofTypeSchema = z.object({
	proof_signing_alg_values_supported: z.array(z.string()).min(1),
	key_attestations_required: KeyAttestationsRequiredSchema.optional(),
});

const proofTypesSupportedSchema = z.object({
	jwt: ProofTypeSchema.optional(),
	attestation: ProofTypeSchema.optional(),
});

const OpenIdClaimSchema = z.object({
	path: z.array(z.union([z.string(), z.null(), z.number().int().nonnegative()])).nonempty(),
	mandatory: z.boolean().optional(),
	svg_id: SvgId.optional().catch(undefined),
	display: OpenidDisplayArray(
		z.object({
			name: z.string().optional(),
			locale: z.string().optional(),
		}),
	).optional(),
});

const commonShape = (mdoc = false) => ({
	credential_metadata: z
		.object({
			display: OpenidDisplayArray(
				z.object({
					name: z.string(),
					description: z.string().optional(),
					background_color: z.string().optional(),
					text_color: z.string().optional(),
					alt_text: z.string().optional(),
					background_image: z
						.object({
							uri: z.string(),
						})
						.optional(),
					locale: z.string().optional(),
					logo: z
						.object({
							uri: z.string(),
							alt_text: z.string().optional(),
						})
						.optional(),
					rendering: z
						.object({
							svg_templates: z.array(OpenidSvgTemplateEntry).optional(),
						})
						.optional(),
				}),
			).optional(),
			claims: z
				.array(OpenIdClaimSchema)
				.min(1)
				.superRefine((claims, ctx) => {
					const seen = new Set<string>();
					const selectors = new Map<string, string>();
					claims.forEach(({ path }, i) => {
						const key = JSON.stringify(path);
						if (seen.has(key)) {
							ctx.addIssue({ code: 'custom', message: 'Duplicate claim path', path: [i, 'path'] });
						}
						seen.add(key);
						for (const [j, part] of path.entries()) {
							const prefix = JSON.stringify(path.slice(0, j));
							// An openid map can have both integer and string keys (Appendix C.2).
							const kind = part === null ? 'wildcard' : mdoc ? 'key' : typeof part;
							if (selectors.has(prefix) && selectors.get(prefix) !== kind) {
								ctx.addIssue({
									code: 'custom',
									message: 'Conflicting claim paths',
									path: [i, 'path'],
								});
								break;
							}
							selectors.set(prefix, kind);
						}
					});
				})
				.transform(sanitizeClaimSvgIds)
				.optional(),
		})
		.optional(),
	scope: z.string(),
	cryptographic_binding_methods_supported: z.array(z.string()).min(1).optional(),
	proof_types_supported: proofTypesSupportedSchema.optional(),
});

const commonSchema = z.object(commonShape());
export const CredentialMetadataSchema = commonSchema.shape.credential_metadata.unwrap();

const sdJwtSchema = commonSchema.extend({
	format: z
		.literal(VerifiableCredentialFormat.VC_SDJWT)
		.or(z.literal(VerifiableCredentialFormat.DC_SDJWT)),
	credential_signing_alg_values_supported: z.array(z.string()).min(1).optional(),
	vct: z.string(),
});

const msoDocSchema = z.object({
	...commonShape(true),
	format: z.literal(VerifiableCredentialFormat.MSO_MDOC),
	doctype: z.string(),
	credential_signing_alg_values_supported: z.array(z.number()).min(1).optional(),
});

export const MsoMdocCredentialMetadataSchema = msoDocSchema.shape.credential_metadata.unwrap();

const jwtVcJsonSchema = commonSchema.extend({
	format: z.literal(VerifiableCredentialFormat.JWT_VC_JSON),
	credential_signing_alg_values_supported: z.array(z.string()).min(1).optional(),
});

export const CredentialConfigurationSupportedSchema = sdJwtSchema
	.or(msoDocSchema)
	.or(jwtVcJsonSchema);

export type CredentialConfigurationSupported = z.infer<
	typeof CredentialConfigurationSupportedSchema
>;

export type OpenIdClaim = z.infer<typeof OpenIdClaimSchema>;

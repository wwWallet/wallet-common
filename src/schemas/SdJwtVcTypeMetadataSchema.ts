import { z } from 'zod';

/** Integrity string per W3C SRI, e.g., "sha256-<base64url>" */
export const IntegrityString = z.string().min(1);

export const Uri = z.string().url();

export const LocaleTag = z.string().min(1);

/** Claim path per §9.1: array of string | null | non-negative integer */
export const ClaimPath = z
	.array(z.union([z.string(), z.null(), z.number().int().nonnegative()]))
	.nonempty();

/** svg_id: [A-Za-z_][A-Za-z0-9_]* per §8.1.2.2 */
export const SvgId = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/);

/** ---------- §8.1.1 "simple" rendering ---------- */
export const LogoMetadata = z.object({
	uri: Uri, // REQUIRED
	['uri#integrity']: IntegrityString.optional(),
	alt_text: z.string().optional(),
});

/** ---------- §8.1.2 "svg_templates" rendering ---------- */
export const RenderingSimple = z.object({
	logo: LogoMetadata.optional(),
	background_image: z
		.object({
			uri: Uri,
			['uri#integrity']: IntegrityString.optional(),
		})
		.optional(),
	background_color: z.string().optional(), // CSS color; keep as string
	text_color: z.string().optional(), // CSS color; keep as string
});

export const SvgTemplateProperties = z
	.object({
		orientation: z.enum(['portrait', 'landscape']).optional(),
		color_scheme: z.enum(['light', 'dark']).optional(),
		contrast: z.enum(['normal', 'high']).optional(),
	})
	.refine(
		(o) => o.orientation !== undefined || o.color_scheme !== undefined || o.contrast !== undefined,
		{
			message:
				'svg_template.properties must contain at least one of orientation, color_scheme, contrast',
		},
	);

export const SvgTemplateEntry = z.object({
	uri: Uri, // REQUIRED
	['uri#integrity']: IntegrityString.optional(),
	properties: SvgTemplateProperties.optional(), // REQUIRED if >1 template; enforced at array level
});

const Rendering = z
	.object({
		simple: RenderingSimple.optional(),
		svg_templates: z.array(SvgTemplateEntry).optional(), // optional here
	})
	.superRefine((val, ctx) => {
		const arr = val.svg_templates;
		if (arr && arr.length > 1) {
			arr.forEach((t, i) => {
				if (!t.properties) {
					ctx.addIssue({
						code: z.ZodIssueCode.custom,
						message: `rendering.svg_templates[${i}].properties is required when more than one template is present`,
						path: ['svg_templates', i, 'properties'],
					});
				}
			});
		}
	});

/** ---------- §8 Display metadata for the TYPE ---------- */
export const TypeDisplayEntry = z.object({
	locale: LocaleTag, // REQUIRED
	name: z.string().min(1), // REQUIRED
	description: z.string().optional(),
	rendering: Rendering.optional(),
});

/** ---------- §9.2 Display metadata for CLAIMS ---------- */
export const ClaimDisplayEntry = z.object({
	locale: LocaleTag, // REQUIRED
	label: z.string().min(1), // REQUIRED
	description: z.string().optional(),
});

/** ---------- §9 Claim metadata entry ---------- */
export const ClaimMetadataEntry = z.object({
	path: ClaimPath, // REQUIRED
	// Omit an unusable display so it cannot overwrite inherited labels.
	display: z
		.array(ClaimDisplayEntry.nullable().catch(null))
		.transform((entries) => {
			const valid = entries.filter((entry) => entry !== null);
			return valid.length ? valid : undefined;
		})
		.optional()
		.catch(undefined),
	mandatory: z.boolean().optional(), // §9.3 d12
	sd: z.enum(['always', 'allowed', 'never']).optional(), // §9.3 (default "allowed")
	svg_id: SvgId.optional().catch(undefined), // §8.1.2.2
});

function validateDisclosureRules(claims: ClaimMetadataEntry[], ctx: z.RefinementCtx) {
	const groups = new Map<string, { always: number[]; never: number[] }>();
	claims.forEach((claim, index) => {
		if (!claim.sd || claim.sd === 'allowed') return;

		// Group array selectors together, then exclude distinct concrete indices.
		const key = JSON.stringify(claim.path.map((part) => (typeof part === 'number' ? null : part)));
		const group = groups.get(key) ?? { always: [], never: [] };
		const opposite = claim.sd === 'always' ? group.never : group.always;
		const conflict = opposite.find((i) =>
			claims[i].path.every(
				(part, j) => part === null || claim.path[j] === null || part === claim.path[j],
			),
		);
		if (conflict !== undefined) {
			ctx.addIssue({
				code: 'custom',
				path: [index, 'sd'],
				message: `Conflicting disclosure rules for claims[${conflict}] and claims[${index}]: always and never`,
			});
		}
		group[claim.sd].push(index);
		groups.set(key, group);
	});
}

/** ---------- §6.2 Type Metadata Document ---------- */
export const TypeMetadata = z
	.object({
		vct: z.string().nonempty('VCT URN cannot be empty'),
		name: z.string().optional(),
		description: z.string().optional(),

		extends: z.string().optional(),
		['extends#integrity']: IntegrityString.optional(),

		display: z.array(TypeDisplayEntry).optional(), // §8
		claims: z
			.array(ClaimMetadataEntry)
			.superRefine(validateDisclosureRules)
			.transform(sanitizeClaimSvgIds)
			.optional(), // §9

		// §7 integrity for the vct reference when used
		['vct#integrity']: IntegrityString.optional(),
	})
	.strip(); // remove unknown fields but don't error

export function sanitizeClaimSvgIds<T extends { path: ClaimPath; svg_id?: string }>(
	claims: T[],
): T[] {
	const byId = Map.groupBy(claims, (claim) => claim.svg_id);
	return claims.map((claim) => {
		const { svg_id } = claim;
		if (!svg_id || (!claim.path.includes(null) && byId.get(svg_id)?.length === 1)) return claim;
		const cleaned = { ...claim };
		delete cleaned.svg_id;
		return cleaned;
	});
}

/** ---------- Exported Types ---------- */
export type TypeMetadata = z.infer<typeof TypeMetadata>;
export type ClaimMetadataEntry = z.infer<typeof ClaimMetadataEntry>;
export type TypeDisplayEntry = z.infer<typeof TypeDisplayEntry>;
export type ClaimDisplayEntry = z.infer<typeof ClaimDisplayEntry>;
export type ClaimPath = z.infer<typeof ClaimPath>;
export type SvgTemplateEntry = z.infer<typeof SvgTemplateEntry>;
export type SvgTemplateProperties = z.infer<typeof SvgTemplateProperties>;

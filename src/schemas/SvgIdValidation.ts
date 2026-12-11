import type { RefinementCtx } from 'zod';

interface MetadataWithSvgClaims {
	claims?: Array<{ svg_id?: string }>;
}

export function validateUniqueSvgIds(value: MetadataWithSvgClaims, ctx: RefinementCtx) {
	const ids = new Set<string>();
	value.claims?.forEach(({ svg_id }, index) => {
		if (!svg_id) return;
		if (ids.has(svg_id)) {
			ctx.addIssue({
				code: 'custom',
				message: `svg_id "${svg_id}" must be unique within the metadata`,
				path: ['claims', index, 'svg_id'],
			});
		}
		ids.add(svg_id);
	});
}

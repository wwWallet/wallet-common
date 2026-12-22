import { z } from 'zod';

/**
 * OpenID4VCI 1.0 (§12.2.4, Appendix B.2): a `display` value is a non-empty
 * array with only one object per language identifier. Language tags are
 * case-insensitive; entries without a locale are not compared.
 */
export const OpenidDisplayArray = <T extends z.ZodType<{ locale?: string }>>(entry: T) =>
	z
		.array(entry)
		.min(1)
		.superRefine((entries, ctx) => {
			const seen = new Set<string>();
			entries.forEach(({ locale }, index) => {
				if (locale === undefined) return;
				const key = locale.toLowerCase();
				if (seen.has(key)) {
					ctx.addIssue({
						code: 'custom',
						message: `Duplicate display locale "${locale}"`,
						path: [index, 'locale'],
					});
				}
				seen.add(key);
			});
		});

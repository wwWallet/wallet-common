import { TypeMetadata } from '../schemas/SdJwtVcTypeMetadataSchema';
import { err, Result } from './Result';

export const VctResolutionErrors = {
	InvalidSchema: 'invalid_schema',
	NotFound: 'not_found',
} as const;

export type VctResolutionError = (typeof VctResolutionErrors)[keyof typeof VctResolutionErrors];

export interface VctDocumentProvider {
	getVctMetadataDocument(vct: string): Promise<Result<TypeMetadata, VctResolutionError>>;
}

export const createVctDocumentResolutionEngine = (
	providers: VctDocumentProvider[],
): VctDocumentProvider => {
	return {
		getVctMetadataDocument: async (vct: string) => {
			try {
				const results = await Promise.all(providers.map((p) => p.getVctMetadataDocument(vct)));

				let invalidSchemaError: Result<TypeMetadata, VctResolutionError> | undefined;
				let mismatchError: Result<TypeMetadata, VctResolutionError> | undefined;
				for (const r of results) {
					if (!r.ok) continue;

					const parsed = TypeMetadata.safeParse(r.value);
					if (parsed.success) {
						// Preserve the original JSON for caching and integrity checks.
						if (parsed.data.vct === vct) return r;

						mismatchError ??= err(
							VctResolutionErrors.NotFound,
							`Requested VCT ${vct}, received ${parsed.data.vct}`,
						);
						continue;
					}

					if (!invalidSchemaError) {
						const error_description = JSON.stringify(parsed.error);
						invalidSchemaError = err(VctResolutionErrors.InvalidSchema, error_description);
					}
				}
				return invalidSchemaError ?? mismatchError ?? err(VctResolutionErrors.NotFound);
			} catch {
				return err(VctResolutionErrors.NotFound);
			}
		},
	};
};

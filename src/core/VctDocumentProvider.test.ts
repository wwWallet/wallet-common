import { assert, describe, it } from 'vitest';
import {
	createVctDocumentResolutionEngine,
	VctDocumentProvider,
	VctResolutionErrors,
} from './VctDocumentProvider';
import { ok, err } from './Result';

const validDoc = (vct: string, name?: string) => ({ vct, ...(name && { name }) });
const invalidDoc = { vct: '' }; // fails TypeMetadata's nonempty() check

const providerReturning = (
	result: Awaited<ReturnType<VctDocumentProvider['getVctMetadataDocument']>>,
): VctDocumentProvider => ({
	getVctMetadataDocument: async () => result,
});

describe('createVctDocumentResolutionEngine', () => {
	it('returns the document from a single provider when valid', async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(ok(validDoc('urn:example:a'))),
		]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(result.ok);
		assert(result.value.vct === 'urn:example:a');
	});

	it('returns NotFound when the single provider has nothing', async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(err(VctResolutionErrors.NotFound)),
		]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(!result.ok);
		assert(result.error === VctResolutionErrors.NotFound);
	});

	it("returns InvalidSchema when the single provider's document fails validation", async () => {
		const engine = createVctDocumentResolutionEngine([providerReturning(ok(invalidDoc as any))]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(!result.ok);
		assert(result.error === VctResolutionErrors.InvalidSchema);
	});

	it("prefers the first provider's valid document over a later one", async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(ok(validDoc('urn:example:a', 'First'))),
			providerReturning(ok(validDoc('urn:example:a', 'Second'))),
		]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(result.ok);
		assert(result.value.name === 'First');
	});

	it('falls through to a later provider when an earlier one returns NotFound', async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(err(VctResolutionErrors.NotFound)),
			providerReturning(ok(validDoc('urn:example:a', 'Second'))),
		]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(result.ok);
		assert(result.value.vct === 'urn:example:a');
	});

	it("falls through to a later provider when an earlier one's document is InvalidSchema", async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(ok(invalidDoc as any)),
			providerReturning(ok(validDoc('urn:example:a', 'Second'))),
		]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(result.ok);
		assert(result.value.vct === 'urn:example:a');
	});

	it('returns NotFound when every provider has nothing', async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(err(VctResolutionErrors.NotFound)),
			providerReturning(err(VctResolutionErrors.NotFound)),
		]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(!result.ok);
		assert(result.error === VctResolutionErrors.NotFound);
	});

	it('falls back to the highest-priority InvalidSchema error when no provider has a valid document', async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(ok(invalidDoc as any)),
			providerReturning(err(VctResolutionErrors.NotFound)),
		]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(!result.ok);
		assert(result.error === VctResolutionErrors.InvalidSchema);
	});

	it('returns NotFound with a description when the returned VCT differs from the request', async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(ok(validDoc('urn:example:other'))),
		]);
		const result = await engine.getVctMetadataDocument('urn:example:a');
		assert(!result.ok);
		assert.equal(result.error, VctResolutionErrors.NotFound);
		assert.equal(
			result.error_description,
			'Requested VCT urn:example:a, received urn:example:other',
		);
	});

	it('uses a matching provider after an earlier provider returns a different VCT', async () => {
		const engine = createVctDocumentResolutionEngine([
			providerReturning(ok(validDoc('urn:example:other'))),
			providerReturning(ok(validDoc('urn:example:a'))),
		]);
		const result = await engine.getVctMetadataDocument('urn:example:a');
		assert(result.ok);
		assert.equal(result.value.vct, 'urn:example:a');
	});

	it.each([
		[ok(validDoc('urn:example:other')), ok(invalidDoc as any)],
		[ok(invalidDoc as any), ok(validDoc('urn:example:other'))],
	])('prioritizes malformed metadata over a VCT mismatch (%j)', async (...results) => {
		const engine = createVctDocumentResolutionEngine(results.map(providerReturning));
		const result = await engine.getVctMetadataDocument('urn:example:a');
		assert(!result.ok);
		assert.equal(result.error, VctResolutionErrors.InvalidSchema);
		assert(result.error_description);
	});

	it('returns NotFound when there are no providers', async () => {
		const engine = createVctDocumentResolutionEngine([]);

		const result = await engine.getVctMetadataDocument('urn:example:a');

		assert(!result.ok);
		assert(result.error === VctResolutionErrors.NotFound);
	});
});

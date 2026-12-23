import { CredentialParsingError } from './error';
import type {
	ClaimMetadataEntry,
	SvgTemplateProperties,
} from './schemas/SdJwtVcTypeMetadataSchema';

export enum VerifiableCredentialFormat {
	VC_SDJWT = 'vc+sd-jwt',
	DC_SDJWT = 'dc+sd-jwt',
	MSO_MDOC = 'mso_mdoc',
	JWT_VC_JSON = 'jwt_vc_json',
}

export enum HashAlgorithm {
	sha_256 = 'sha-256',
	sha_384 = 'sha-384',
	sha_512 = 'sha-512',
}

export enum DigestHashAlgorithm {
	SHA_256 = 'SHA-256',
}

export type CredentialIssuer = {
	id: string; // must have the value of "iss" attribute of an SD-JWT VC credential
	name: string;

	// ...other metadata
};

export type CredentialClaims = Record<string, unknown>;

export type CustomResult<T, E> = { success: true; value: T } | { success: false; error: E };

export type ParserResult =
	{ success: true; value: ParsedCredential } | { success: false; error: CredentialParsingError };

export type CredentialPayload = {
	iss: string;
	vct: string;
	[key: string]: unknown;
};

export type MetadataError = {
	error: CredentialParsingError;
};

export type MetadataWarning = {
	code: CredentialParsingError;
};

export type CredentialClaimPath = Array<string>;

export type FriendlyNameCallback = (preferredLangs?: string[]) => Promise<string | null>;

export type ImageDataUriCallback = (
	filter?: Array<CredentialClaimPath>,
	preferredLangs?: string[],
	svgPreference?: SvgTemplateProperties,
) => Promise<string | null>;

export type AugmentedClaimMetadataEntry = ClaimMetadataEntry & {
	required?: boolean;
};

export type TypeMetadataResult = {
	claims?: Array<AugmentedClaimMetadataEntry>;
};

export type ParsedCredential = {
	metadata: {
		credential:
			| {
					format: VerifiableCredentialFormat.VC_SDJWT | VerifiableCredentialFormat.DC_SDJWT;
					vct: string;
					name: FriendlyNameCallback;
					TypeMetadata: TypeMetadataResult;
					image: {
						dataUri: ImageDataUriCallback;
					};
			  }
			| {
					format: VerifiableCredentialFormat.MSO_MDOC;
					doctype: string;
					name: FriendlyNameCallback;
					TypeMetadata: TypeMetadataResult;
					image: {
						dataUri: ImageDataUriCallback;
					};
			  };
		issuer: CredentialIssuer;
	};
	validityInfo: {
		validUntil?: Date;
		validFrom?: Date;
		signed?: Date;
	};
	signedClaims: CredentialClaims;
	warnings?: Array<MetadataWarning>;
};

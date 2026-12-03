import type { ManifestSetPolicy } from "../../src/wire/protocol.js";

/** Uncompressed P-256 generator, twice: the encrypt half and the signing half. */
const GENERATOR =
  "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
  "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

const DOUBLED =
  "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978" +
  "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";

/** Two of two, the smallest set a mainnet policy may pin. */
export const fixtureManifestSet: ManifestSetPolicy = {
  threshold: 2,
  members: [
    { alias: "fixture-operator-1", publicKey: GENERATOR + GENERATOR },
    { alias: "fixture-operator-2", publicKey: DOUBLED + DOUBLED },
  ],
};

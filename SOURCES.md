# Where SHA-256 and HMAC come from

The 18 files of `sha256/` and `hmac/` are copies from <https://github.com/rattle-foundation/rattle>, commit
`1a4ce60ad2e0259ff7cadb00b306e56b8c7382b6`, by the Open Rattle and Rattle Foundation contributors, under the Apache
License 2.0 (`LICENSE`, `NOTICE`, and its own two notices, `NOTICE-rattle-root` and `NOTICE-rattle`). What differs from
the originals:

- the names of the crates, `sha256` and `hmac` there, in the modules, in one `use` and in comments;
- `src/sha256.rt` and `src/hmac.rt` are called `src/code.rt`. A new `src/lib.rt` of a few lines gives out what they
  hold. With that root, Rattle also refuses any input or output in them, which the originals don't promise. It puts
  `code-` before the name of each goal, so the proofs say it too;
- the first line of those two files, `#![targets("x86_64-linux")]`, is now the first line of the new `src/lib.rt`;
- the comment at the top of those two files, which spoke of files that are not here, and the word `verify` in the
  comment of `HmacSha256`: that function is not in the proved file;
- a line in each changed file that says where it comes from.

No statement, no proof and no line of code is changed otherwise. The SHA-256 of each original:

| Here | There | SHA-256 of the original |
|---|---|---|
| `sha256/src/code.rt` | `stack/crypto/src/sha256.rt` | `d0843735f67e31c516563a215411ec9f2cc29ae83e3a50b1d638a1ed512a6d1b` |
| `sha256/specs/Lib.antt` | `stack/crypto/specs/Lib.antt` | `0b696496767b6582f8c8b73dfaa80711adcf1ac758effff353a93c522c07e135` |
| `sha256/specs/Sizes.antt` | `stack/crypto/specs/Sizes.antt` | `0788051e257bbb5aec395aba72ab44bb4f30f2701a42fc810a404f2006f6710d` |
| `sha256/proofs/Compress.antt` | `stack/crypto/proofs/Compress.antt` | `6a734ba413650fbaa4b80f684cffec916576656c6905d7c2f5ad4cfcfe20f9f3` |
| `sha256/proofs/Fips.antt` | `stack/crypto/proofs/Fips.antt` | `cd229c4ca9fc801f8ce5ee345acc7b9766806de59b989f64b8320ced074b47f7` |
| `sha256/proofs/Hash.antt` | `stack/crypto/proofs/Hash.antt` | `5b0455443090e398b58fb90614cc1ba1d7045963ecec4b413aea784a35976e9f` |
| `sha256/proofs/Invariants.antt` | `stack/crypto/proofs/Invariants.antt` | `4944c2f5f82f178617b56c8f7359e2ae5b76e93caafe5271e028ffe05a3d4cf4` |
| `sha256/proofs/Lib.antt` | `stack/crypto/proofs/Lib.antt` | `a87883b33bf873c3b48e070b3142c79afa65d4e014564669f2661eb8c4ddcedc` |
| `sha256/proofs/Message.antt` | `stack/crypto/proofs/Message.antt` | `4891543492f580294189041a5cbcb4e3d7ef96abb1fc46fa144ac039cfdfef78` |
| `sha256/proofs/Pad.antt` | `stack/crypto/proofs/Pad.antt` | `a16fa12be5866a5b240312c7b0316c714ee90bb2ab5a7eda5f9e9a9256719272` |
| `sha256/proofs/Update.antt` | `stack/crypto/proofs/Update.antt` | `ad9ad34aac6186f59325c970e640964302aa23cfca5af6fbe64f33abdc000889` |
| `hmac/src/code.rt` | `stack/crypto/hmac/src/hmac.rt` | `b48a71e253268909d7d0c63654bd977868e43e6853b61070b8b20fe7ed2eda0f` |
| `hmac/specs/Lib.antt` | `stack/crypto/hmac/specs/Lib.antt` | `7e02068e1ff512cfffb905c45e2d226ed06f65c8614865bcbf950809c4e21768` |
| `hmac/specs/Sizes.antt` | `stack/crypto/hmac/specs/Sizes.antt` | `9497cfecf150d8f6abf10eeb2e462e41733a67d87c979c55bdccb0ccd8ad456b` |
| `hmac/proofs/Invariants.antt` | `stack/crypto/hmac/proofs/Invariants.antt` | `3a0f4a556b5f7330830622562f0920f920e9b6b243868c3fcc4cf47866288039` |
| `hmac/proofs/Key.antt` | `stack/crypto/hmac/proofs/Key.antt` | `0d72cdcf88b3d22aa5ad1e2cf5191f40f877fd599ad29e4ca702bb4023b61a6a` |
| `hmac/proofs/Lib.antt` | `stack/crypto/hmac/proofs/Lib.antt` | `435ab066f3c969a03203594c9a16d9a7a81b0c7c853f0e83c80de5faf0743709` |
| `hmac/proofs/Tag.antt` | `stack/crypto/hmac/proofs/Tag.antt` | `6e2b6a7180004bec3c9ff6bbfb959f29f9cb38937a70ab305b2a0904f6af1f84` |

They are copied because a package that needs another package cannot be published yet.

`same`, the compare in `src/lib.rt`, and `proofs/Same.antt` follow `stack/crypto/aead` of the same commit.

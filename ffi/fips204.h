#ifndef __FIPS204_H__
#define __FIPS204_H__
/*
  Minimalist ML-DSA C interface
  Author: Daniel Kahn Gillmor <dkg@fifthhorseman.net>

  Memory allocation and tracking are entirely the job of the caller.
  The library uses the caller's stack and no heap. In an optimized build
  a call needs at most 128, 192 and 256 KiB of stack for ML-DSA-44, 65
  and 87. A thread needs more than that, for its own data; see
  pthread_attr_setstacksize().

  An output must not overlap any other buffer passed to the same call;
  for example, a message must not lie inside the signature struct.

  The shared object backing this interface has no internal state
  between calls, and should be completely reentrant.

  keygen, sign, sign_deterministic, hash_sign and hash_sign_deterministic
  are static inline functions in this header, not exported by the
  library. Callers in other languages call what these call:
  keygen_from_seed, sign_with_seed or hash_sign_with_seed. A NULL seed
  takes fresh randomness from the OS RNG, for a random key pair or a
  hedged signature. An all-zero seed gives a deterministic signature, or
  a key pair that anyone can compute. FIPS 204 (section 3.4) advises
  against deterministic signatures where side-channel or fault attacks
  are a concern.

  These functions return 0 (ML_DSA_OK) on success, or a more specific
  non-zero octet on error. After an error, a key or signature struct
  passed for output still holds what it held before the call. Do not use
  it, and do not send it.
*/
#include <stddef.h>
#include <stdint.h>

typedef uint8_t ml_dsa_err;

static const ml_dsa_err ML_DSA_OK = 0;
static const ml_dsa_err ML_DSA_NULL_PTR_ERROR = 1;
static const ml_dsa_err ML_DSA_SERIALIZATION_ERROR = 2;
static const ml_dsa_err ML_DSA_DESERIALIZATION_ERROR = 3;
static const ml_dsa_err ML_DSA_KEYGEN_ERROR = 4;
static const ml_dsa_err ML_DSA_SIGN_ERROR = 5;
static const ml_dsa_err ML_DSA_VERIFICATION_ERROR = 6;
static const ml_dsa_err ML_DSA_VERIFICATION_FAILURE = 7;


typedef struct ml_dsa_seed {
  uint8_t data[32];
} ml_dsa_seed;


/* DER-encoded OIDs for convenience for hash_sign and hash_verify. With
   these, a digest must have the output length of the hash function (32
   bytes for SHAKE128, 64 for SHAKE256). Of any other OID the library
   checks only the DER tag and length, and it takes a digest of 1 to 1024
   bytes, so it also signs a message passed in place of its digest.

   To keep the strength of the parameter set (FIPS 204 section 5.4), use
   a digest of at least 32 bytes for ML-DSA-44, 48 for ML-DSA-65 and 64
   for ML-DSA-87. For any other OID, the hash function itself also needs
   128, 192 or 256 bits of strength against collisions. The library does
   not check the strength. */
static const uint8_t ML_DSA_SHA2_224[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04 };
static const uint8_t ML_DSA_SHA2_256[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const uint8_t ML_DSA_SHA2_384[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
static const uint8_t ML_DSA_SHA2_512[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };
static const uint8_t ML_DSA_SHA2_512_224[] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05 };
static const uint8_t ML_DSA_SHA2_512_256[] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06 };
static const uint8_t ML_DSA_SHA3_224[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07 };
static const uint8_t ML_DSA_SHA3_256[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08 };
static const uint8_t ML_DSA_SHA3_384[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09 };
static const uint8_t ML_DSA_SHA3_512[]     = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a };
static const uint8_t ML_DSA_SHAKE_128[]    = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b };
static const uint8_t ML_DSA_SHAKE_256[]    = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c };


/* Keys, seeds and signatures are fixed-size structs, and the library
   is given no length: a buffer passed as one, input or output, must be
   a whole struct. A received public key or signature is invalid unless
   its length is exactly the size of its struct (FIPS 204 section
   3.6.2). Check this before passing it to a function: the library
   reads the whole struct and cannot notice bytes added at the end. */
typedef struct ml_dsa_44_private_key {
  uint8_t data[2560];
} ml_dsa_44_private_key;
typedef struct ml_dsa_44_public_key {
  uint8_t data[1312];
} ml_dsa_44_public_key;
typedef struct ml_dsa_44_signature {
  uint8_t data[2420];
} ml_dsa_44_signature;

typedef struct ml_dsa_65_private_key {
  uint8_t data[4032];
} ml_dsa_65_private_key;
typedef struct ml_dsa_65_public_key {
  uint8_t data[1952];
} ml_dsa_65_public_key;
typedef struct ml_dsa_65_signature {
  uint8_t data[3309];
} ml_dsa_65_signature;

typedef struct ml_dsa_87_private_key {
  uint8_t data[4896];
} ml_dsa_87_private_key;
typedef struct ml_dsa_87_public_key {
  uint8_t data[2592];
} ml_dsa_87_public_key;
typedef struct ml_dsa_87_signature {
  uint8_t data[4627];
} ml_dsa_87_signature;

#ifdef  __cplusplus
extern "C" {
#endif


/* Fills seed_out from the OS RNG. Returns ML_DSA_KEYGEN_ERROR, with
   seed_out zeroed, if the RNG fails. */
ml_dsa_err ml_dsa_populate_seed(ml_dsa_seed *seed_out);

/* ML-DSA-44 */
ml_dsa_err ml_dsa_44_keygen_from_seed(const ml_dsa_seed *seed,
                                      ml_dsa_44_public_key *public_out,
                                      ml_dsa_44_private_key *private_out);

static inline ml_dsa_err ml_dsa_44_keygen(ml_dsa_44_public_key *public_out,
                            ml_dsa_44_private_key *private_out) {
  return ml_dsa_44_keygen_from_seed(NULL,
                                    public_out,
                                    private_out);
}


ml_dsa_err ml_dsa_44_get_public_key(const ml_dsa_44_private_key *private_key,
                                    ml_dsa_44_public_key *public_out);

ml_dsa_err ml_dsa_44_sign_with_seed(const ml_dsa_44_private_key *private_key,
                                    const uint8_t *message,
                                    size_t message_size,
                                    const uint8_t *context,
                                    size_t context_size,
                                    const ml_dsa_seed *seed,
                                    ml_dsa_44_signature *signature_out);

static inline ml_dsa_err ml_dsa_44_sign_deterministic(const ml_dsa_44_private_key *private_key,
                                        const uint8_t *message,
                                        size_t message_size,
                                        const uint8_t *context,
                                        size_t context_size,
                                        ml_dsa_44_signature *signature_out) {
  ml_dsa_seed seed = { { 0 } };
  return ml_dsa_44_sign_with_seed(private_key,
                                  message, message_size,
                                  context, context_size,
                                  &seed, signature_out);
}
static inline ml_dsa_err ml_dsa_44_sign(const ml_dsa_44_private_key *private_key,
                                 const uint8_t *message,
                                 size_t message_size,
                                 const uint8_t *context,
                                 size_t context_size,
                                 ml_dsa_44_signature *signature_out) {
  return ml_dsa_44_sign_with_seed(private_key,
                                  message, message_size,
                                  context, context_size,
                                  NULL, signature_out);
}



/* Returns 0 (ML_DSA_OK) if the signature is valid, else a positive code. */
ml_dsa_err ml_dsa_44_verify(const ml_dsa_44_public_key *public_key,
                            const ml_dsa_44_signature *signature,
                            const uint8_t *message,
                            size_t message_size,
                            const uint8_t *context,
                            size_t context_size);

ml_dsa_err ml_dsa_44_hash_sign_with_seed(const ml_dsa_44_private_key *private_key,
                                         const uint8_t *hash,
                                         size_t hash_size,
                                         const uint8_t *context,
                                         size_t context_size,
                                         const uint8_t *hash_oid,
                                         size_t hash_oid_size,
                                         const ml_dsa_seed *seed,
                                         ml_dsa_44_signature *signature_out);

static inline ml_dsa_err ml_dsa_44_hash_sign_deterministic(const ml_dsa_44_private_key *private_key,
                                             const uint8_t *hash,
                                             size_t hash_size,
                                             const uint8_t *context,
                                             size_t context_size,
                                             const uint8_t *hash_oid,
                                             size_t hash_oid_size,
                                             ml_dsa_44_signature *signature_out) {
  ml_dsa_seed seed = { { 0 } };
  return ml_dsa_44_hash_sign_with_seed(private_key,
                                       hash, hash_size,
                                       context, context_size,
                                       hash_oid, hash_oid_size,
                                       &seed, signature_out);
}
static inline ml_dsa_err ml_dsa_44_hash_sign(const ml_dsa_44_private_key *private_key,
                                      const uint8_t *hash,
                                      size_t hash_size,
                                      const uint8_t *context,
                                      size_t context_size,
                                      const uint8_t *hash_oid,
                                      size_t hash_oid_size,
                                      ml_dsa_44_signature *signature_out) {
  return ml_dsa_44_hash_sign_with_seed(private_key,
                                       hash, hash_size,
                                       context, context_size,
                                       hash_oid, hash_oid_size,
                                       NULL, signature_out);
}


/* Returns 0 (ML_DSA_OK) if the signature is valid, else a positive code. */
ml_dsa_err ml_dsa_44_hash_verify(const ml_dsa_44_public_key *public_key,
                                 const ml_dsa_44_signature *signature,
                                 const uint8_t *hash,
                                 size_t hash_size,
                                 const uint8_t *context,
                                 size_t context_size,
                                 const uint8_t *hash_oid,
                                 size_t hash_oid_size);

/* ML-DSA-65 */
ml_dsa_err ml_dsa_65_keygen_from_seed(const ml_dsa_seed *seed,
                                      ml_dsa_65_public_key *public_out,
                                      ml_dsa_65_private_key *private_out);

static inline ml_dsa_err ml_dsa_65_keygen(ml_dsa_65_public_key *public_out,
                            ml_dsa_65_private_key *private_out) {
  return ml_dsa_65_keygen_from_seed(NULL,
                                    public_out,
                                    private_out);
}
ml_dsa_err ml_dsa_65_get_public_key(const ml_dsa_65_private_key *private_key,
                                    ml_dsa_65_public_key *public_out);

ml_dsa_err ml_dsa_65_sign_with_seed(const ml_dsa_65_private_key *private_key,
                                    const uint8_t *message,
                                    size_t message_size,
                                    const uint8_t *context,
                                    size_t context_size,
                                    const ml_dsa_seed *seed,
                                    ml_dsa_65_signature *signature_out);

static inline ml_dsa_err ml_dsa_65_sign_deterministic(const ml_dsa_65_private_key *private_key,
                                        const uint8_t *message,
                                        size_t message_size,
                                        const uint8_t *context,
                                        size_t context_size,
                                        ml_dsa_65_signature *signature_out) {
  ml_dsa_seed seed = { { 0 } };
  return ml_dsa_65_sign_with_seed(private_key,
                                  message, message_size,
                                  context, context_size,
                                  &seed, signature_out);
}

static inline ml_dsa_err ml_dsa_65_sign(const ml_dsa_65_private_key *private_key,
                                 const uint8_t *message,
                                 size_t message_size,
                                 const uint8_t *context,
                                 size_t context_size,
                                 ml_dsa_65_signature *signature_out) {
  return ml_dsa_65_sign_with_seed(private_key,
                                  message, message_size,
                                  context, context_size,
                                  NULL, signature_out);
}


/* Returns 0 (ML_DSA_OK) if the signature is valid, else a positive code. */
ml_dsa_err ml_dsa_65_verify(const ml_dsa_65_public_key *public_key,
                            const ml_dsa_65_signature *signature,
                            const uint8_t *message,
                            size_t message_size,
                            const uint8_t *context,
                            size_t context_size);

ml_dsa_err ml_dsa_65_hash_sign_with_seed(const ml_dsa_65_private_key *private_key,
                                         const uint8_t *hash,
                                         size_t hash_size,
                                         const uint8_t *context,
                                         size_t context_size,
                                         const uint8_t *hash_oid,
                                         size_t hash_oid_size,
                                         const ml_dsa_seed *seed,
                                         ml_dsa_65_signature *signature_out);

static inline ml_dsa_err ml_dsa_65_hash_sign_deterministic(const ml_dsa_65_private_key *private_key,
                                             const uint8_t *hash,
                                             size_t hash_size,
                                             const uint8_t *context,
                                             size_t context_size,
                                             const uint8_t *hash_oid,
                                             size_t hash_oid_size,
                                             ml_dsa_65_signature *signature_out) {
  ml_dsa_seed seed = { { 0 } };
  return ml_dsa_65_hash_sign_with_seed(private_key,
                                       hash, hash_size,
                                       context, context_size,
                                       hash_oid, hash_oid_size,
                                       &seed, signature_out);
}

static inline ml_dsa_err ml_dsa_65_hash_sign(const ml_dsa_65_private_key *private_key,
                               const uint8_t *hash,
                               size_t hash_size,
                               const uint8_t *context,
                               size_t context_size,
                               const uint8_t *hash_oid,
                               size_t hash_oid_size,
                               ml_dsa_65_signature *signature_out) {
  return ml_dsa_65_hash_sign_with_seed(private_key,
                                       hash, hash_size,
                                       context, context_size,
                                       hash_oid, hash_oid_size,
                                       NULL, signature_out);
}

/* Returns 0 (ML_DSA_OK) if the signature is valid, else a positive code. */
ml_dsa_err ml_dsa_65_hash_verify(const ml_dsa_65_public_key *public_key,
                                 const ml_dsa_65_signature *signature,
                                 const uint8_t *hash,
                                 size_t hash_size,
                                 const uint8_t *context,
                                 size_t context_size,
                                 const uint8_t *hash_oid,
                                 size_t hash_oid_size);

/* ML-DSA-87 */
ml_dsa_err ml_dsa_87_keygen_from_seed(const ml_dsa_seed *seed,
                                      ml_dsa_87_public_key *public_out,
                                      ml_dsa_87_private_key *private_out);

static inline ml_dsa_err ml_dsa_87_keygen(ml_dsa_87_public_key *public_out,
                            ml_dsa_87_private_key *private_out) {
  return ml_dsa_87_keygen_from_seed(NULL,
                                    public_out,
                                    private_out);
}

ml_dsa_err ml_dsa_87_get_public_key(const ml_dsa_87_private_key *private_key,
                                    ml_dsa_87_public_key *public_out);

ml_dsa_err ml_dsa_87_sign_with_seed(const ml_dsa_87_private_key *private_key,
                                    const uint8_t *message,
                                    size_t message_size,
                                    const uint8_t *context,
                                    size_t context_size,
                                    const ml_dsa_seed *seed,
                                    ml_dsa_87_signature *signature_out);

static inline ml_dsa_err ml_dsa_87_sign_deterministic(const ml_dsa_87_private_key *private_key,
                                        const uint8_t *message,
                                        size_t message_size,
                                        const uint8_t *context,
                                        size_t context_size,
                                        ml_dsa_87_signature *signature_out) {
  ml_dsa_seed seed = { { 0 } };
  return ml_dsa_87_sign_with_seed(private_key,
                                  message, message_size,
                                  context, context_size,
                                  &seed, signature_out);
}
static inline ml_dsa_err ml_dsa_87_sign(const ml_dsa_87_private_key *private_key,
                          const uint8_t *message,
                          size_t message_size,
                          const uint8_t *context,
                          size_t context_size,
                          ml_dsa_87_signature *signature_out) {
  return ml_dsa_87_sign_with_seed(private_key,
                                  message, message_size,
                                  context, context_size,
                                  NULL, signature_out);
}


/* Returns 0 (ML_DSA_OK) if the signature is valid, else a positive code. */
ml_dsa_err ml_dsa_87_verify(const ml_dsa_87_public_key *public_key,
                            const ml_dsa_87_signature *signature,
                            const uint8_t *message,
                            size_t message_size,
                            const uint8_t *context,
                            size_t context_size);

ml_dsa_err ml_dsa_87_hash_sign_with_seed(const ml_dsa_87_private_key *private_key,
                                         const uint8_t *hash,
                                         size_t hash_size,
                                         const uint8_t *context,
                                         size_t context_size,
                                         const uint8_t *hash_oid,
                                         size_t hash_oid_size,
                                         const ml_dsa_seed *seed,
                                         ml_dsa_87_signature *signature_out);

static inline ml_dsa_err ml_dsa_87_hash_sign_deterministic(const ml_dsa_87_private_key *private_key,
                                                    const uint8_t *hash,
                                                    size_t hash_size,
                                                    const uint8_t *context,
                                                    size_t context_size,
                                                    const uint8_t *hash_oid,
                                                    size_t hash_oid_size,
                                                    ml_dsa_87_signature *signature_out) {
  ml_dsa_seed seed = { { 0 } };
  return ml_dsa_87_hash_sign_with_seed(private_key,
                                       hash, hash_size,
                                       context, context_size,
                                       hash_oid, hash_oid_size,
                                       &seed, signature_out);

}

static inline ml_dsa_err ml_dsa_87_hash_sign(const ml_dsa_87_private_key *private_key,
                                      const uint8_t *hash,
                                      size_t hash_size,
                                      const uint8_t *context,
                                      size_t context_size,
                                      const uint8_t *hash_oid,
                                      size_t hash_oid_size,
                                      ml_dsa_87_signature *signature_out) {
  return ml_dsa_87_hash_sign_with_seed(private_key,
                                       hash, hash_size,
                                       context, context_size,
                                       hash_oid, hash_oid_size,
                                       NULL, signature_out);
}

/* Returns 0 (ML_DSA_OK) if the signature is valid, else a positive code. */
ml_dsa_err ml_dsa_87_hash_verify(const ml_dsa_87_public_key *public_key,
                                 const ml_dsa_87_signature *signature,
                                 const uint8_t *hash,
                                 size_t hash_size,
                                 const uint8_t *context,
                                 size_t context_size,
                                 const uint8_t *hash_oid,
                                 size_t hash_oid_size);


#ifdef  __cplusplus
} /* extern "C" */
#endif
#endif /* __FIPS204_H__ */

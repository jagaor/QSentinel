#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/dh.h>
#include <openssl/dsa.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/evp.h>

int demo(void) {
    RSA *r = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(r, 2048, e, NULL);

    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);

    DH *dh = DH_new();
    DH_generate_parameters_ex(dh, 2048, DH_GENERATOR_2, NULL);

    DSA *dsa = DSA_new();
    DSA_generate_parameters_ex(dsa, 1024, NULL, 0, NULL, NULL, NULL);

    unsigned char buf[16];
    MD5_CTX m; MD5_Init(&m); MD5_Update(&m, "x", 1); MD5_Final(buf, &m);

    SHA_CTX s; SHA1_Init(&s); SHA1_Update(&s, "x", 1); SHA1_Final(buf, &s);

    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    return 0;
}

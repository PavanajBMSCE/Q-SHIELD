/* libjwt (migrated) as a JOSE peer.  issue ALG KEY | verify ALG KEY TOKENFILE */
#include <jwt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int take(jwt_t *jwt, jwt_config_t *config)
{
	jwt_value_t v;
	jwt_set_GET_STR(&v, "sub");
	if (jwt_claim_get(jwt, &v) == JWT_VALUE_ERR_NONE)
		snprintf(config->ctx, 64, "%s", v.str_val);
	return 0;
}

int main(int argc, char **argv)
{
	static char token[65536], sub[64];
	jwt_alg_t alg = argc > 3 ? jwt_str_alg(argv[2]) : JWT_ALG_INVAL;
	jwk_set_t *set = argc > 3 ? jwks_create_fromkey_file(argv[3], JWK_KEY_TRY_HMAC) : NULL;
	const jwk_item_t *key = set ? jwks_item_get(set, 0) : NULL;

	if (alg == JWT_ALG_INVAL || key == NULL || jwks_item_error(key)) {
		printf("INVALID %s", alg == JWT_ALG_INVAL ? "unknown algorithm" : "unusable key");
		return 0;
	}
	if (!strcmp(argv[1], "issue")) {
		jwt_builder_t *b = jwt_builder_new();
		jwt_value_t v;
		char *out;
		jwt_builder_enable_iat(b, 0);
		jwt_set_SET_STR(&v, "sub", "peer");
		if (jwt_builder_setkey(b, alg, key) || jwt_builder_claim_set(b, &v) || (out = jwt_builder_generate(b)) == NULL)
			printf("INVALID %s", jwt_builder_error_msg(b));
		else
			printf("%s", out);
		return 0;
	}
	FILE *f = fopen(argv[4], "r");
	if (!f || fscanf(f, "%65535s", token) != 1)
		return 1;
	jwt_checker_t *c = jwt_checker_new();
	if (jwt_checker_setkey(c, alg, key) || jwt_checker_setcb(c, take, sub) || jwt_checker_verify(c, token))
		printf("INVALID %s", jwt_checker_error_msg(c));
	else
		printf("VALID %s", sub);
	return 0;
}

// jwt-cpp (migrated) as a JOSE peer.  issue ALG KEY | verify ALG KEY TOKENFILE
#include <fstream>
#include <iostream>
#include <iterator>
#include <jwt-cpp/jwt.h>

template<class A> void go(const std::string& op, A a, const std::string& token) {
	if (op == "issue") std::cout << jwt::create().set_subject("peer").sign(a);
	else {
		auto t = jwt::decode(token);
		jwt::verify().allow_algorithm(a).verify(t);
		std::cout << "VALID " << t.get_subject();
	}
}
static std::string slurp(const char* p) { std::ifstream f(p, std::ios::binary); return {std::istreambuf_iterator<char>(f), {}}; }
int main(int argc, char** argv) try {
	const std::string op = argv[1], alg = argv[2], key = slurp(argv[3]), token = argc > 4 ? slurp(argv[4]) : "";
	const std::string pub = op == "issue" ? "" : key, priv = op == "issue" ? key : "";
	if (alg == "ML-DSA-44") go(op, jwt::algorithm::mldsa44(pub, priv), token);
	else if (alg == "ML-DSA-65") go(op, jwt::algorithm::mldsa65(pub, priv), token);
	else if (alg == "ML-DSA-87") go(op, jwt::algorithm::mldsa87(pub, priv), token);
	else if (alg == "HS256") go(op, jwt::algorithm::hs256(key), token);
#ifdef QS_CLASSICAL
	else if (alg == "RS256") go(op, jwt::algorithm::rs256(pub, priv), token);
	else if (alg == "ES256") go(op, jwt::algorithm::es256(pub, priv), token);
#endif
	else std::cout << "INVALID unknown algorithm";
	return 0;
} catch (const std::exception& e) { std::cout << "INVALID " << e.what(); return 0; }

#ifndef _THREADS_INTERACTIVE_SILENTUSERVERIFIER_HPP_
#define _THREADS_INTERACTIVE_SILENTUSERVERIFIER_HPP_

#include <privmx/endpoint/core/UserVerifierInterface.hpp>
#include <vector>

// Accepts every key without asking anything, which is what the library's default verifier does too - the
// only difference is that this one keeps quiet. The default writes a warning to std::cerr, and a stray
// write to the terminal scrambles the ncurses screen this example draws on.
// It verifies nothing, so it is not what an application should ship. With a service to ask, implement
// UserVerifierInterface against it; without one, Connection::useKeyContinuity gives a real verifier that
// needs no service.
class SilentUserVerifier : public privmx::endpoint::core::UserVerifierInterface {
public:
    std::vector<bool> verify(const std::vector<privmx::endpoint::core::VerificationRequest>& request) override {
        return std::vector<bool>(request.size(), true);
    }
};

#endif // _THREADS_INTERACTIVE_SILENTUSERVERIFIER_HPP_

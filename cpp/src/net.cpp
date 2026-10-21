#include "net.h"

namespace rivet {

namespace {
class NullNetwork : public NetBackend {
public:
    void send(std::vector<u8>) override {}
};
}  // namespace

std::unique_ptr<NetBackend> make_user_network() { return std::make_unique<NullNetwork>(); }

}  // namespace rivet

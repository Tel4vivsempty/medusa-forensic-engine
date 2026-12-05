#include "trust_engine.hpp"

int main() {
    const std::string a(64, 'a'),
                      b(64, 'b'),
                      c(64, 'c');

    std::vector<Observation> v = {
        {"E1", a, "A", 1},
        {"E2", a, "B", 1},
        {"E3", a, "C", 1},
        {"E4", b, "D", -1}
    };

    auto s = evaluate(v);

    assert(s.groups == 2 &&
           s.support == 1 && s.oppose == 1);

    auto d = evaluate(v, {{"E3", "E4"}});

    assert(d.groups == 1 && d.mixed == 1);

    v.push_back({"E5", c, "", 1});
    assert(evaluate(v).unresolved == 1);

    v.back().source = "D";
    assert(evaluate(v).mixed == 1);

    std::cout << "MNE TRUST: SELFTEST OK\n"
              << "Groups: " << s.groups
              << " | Support: " << s.support
              << " | Oppose: " << s.oppose << '\n'
              << "Decision: HUMAN_REVIEW\n";
}

#include "evidence_graph.hpp"

int main() {
    EvidenceGraph g;

    g.add({"E001", std::string(64, 'a'),
           "source-A"});

    g.add({"E002", std::string(64, 'a'),
           "source-B"});

    g.add({"E003", std::string(64, 'b'),
           "source-C"});

    assert(g.duplicates("E001") ==
           std::vector<std::string>{"E002"});

    assert(g.link("E001", "E003",
           Relation::Contradicts));

    assert(!g.link("E003", "E001",
           Relation::Contradicts));

    assert(g.link("E002", "E001",
           Relation::DependsOn));

    try {
        g.add({"E001", std::string(64, 'b'),
               "source-D"});
        return 1;
    } catch (const std::invalid_argument&) {}

    try {
        g.link("E001", "missing",
               Relation::Supports);
        return 1;
    } catch (const std::invalid_argument&) {}

    try {
        g.add({"E004", "bad-hash", "source-D"});
        return 1;
    } catch (const std::invalid_argument&) {}

    assert(g.size() == 3 && g.relations() == 2);

    std::cout << "MNE v0.1: SELFTEST OK\n";
    std::cout << "Nodes: " << g.size()
              << " | Relations: "
              << g.relations() << '\n';
}

#include "evidence_graph.hpp"
#include "trust_engine.hpp"

Summary infer(
    const EvidenceGraph& graph,
    const std::map<std::string, int>& stances
) {
    std::vector<Observation> observations;
    std::vector<std::pair<
        std::string, std::string
    >> dependencies;

    for (const auto& [id, e] : graph.all_nodes()) {
        observations.push_back({
            id, e.sha256, e.source,
            stances.at(id)
        });
    }

    for (const auto& [a, b, r] : graph.all_edges()) {
        if (r == Relation::DependsOn)
            dependencies.emplace_back(a, b);
    }

    return evaluate(observations, dependencies);
}

int main() {
    EvidenceGraph graph;

    graph.add({"E1", std::string(64,'a'), "A"});
    graph.add({"E2", std::string(64,'a'), "B"});
    graph.add({"E3", std::string(64,'b'), "C"});
    graph.add({"E4", std::string(64,'c'), "D"});

    graph.link("E1", "E2", Relation::DependsOn);
    graph.link("E2", "E3", Relation::DependsOn);
    graph.link("E3", "E4", Relation::Contradicts);

    auto result = infer(graph, {
        {"E1", 1}, {"E2", 1},
        {"E3", 1}, {"E4", -1}
    });

    assert(result.groups == 2);
    assert(result.support == 1);
    assert(result.oppose == 1);

    std::cout << "MEDUSA NEURAL ENGINE v0.2\n"
              << "Integration: OK\n"
              << "Nodes: " << graph.size() << '\n'
              << "Relations: " << graph.relations() << '\n'
              << "Groups: " << result.groups << '\n'
              << "Support: " << result.support << '\n'
              << "Oppose: " << result.oppose << '\n'
              << "Decision: HUMAN_REVIEW\n";
}

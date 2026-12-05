#include "evidence_graph.hpp"
#include "trust_engine.hpp"
#include <sqlite3.h>
#include <memory>

template<class F>
void query(sqlite3* db, const char* sql, F process) {
    sqlite3_stmt* raw = nullptr;

    if (sqlite3_prepare_v2(
        db, sql, -1, &raw, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));

    std::unique_ptr<sqlite3_stmt,
        decltype(&sqlite3_finalize)>
        stmt(raw, sqlite3_finalize);

    int rc;

    while ((rc = sqlite3_step(raw)) == SQLITE_ROW)
        process(raw);

    if (rc != SQLITE_DONE)
        throw std::runtime_error(sqlite3_errmsg(db));
}

std::string field(sqlite3_stmt* s, int n) {
    const auto* p = sqlite3_column_text(s, n);
    if (!p)
        throw std::runtime_error("NULL field");

    return std::string(
        reinterpret_cast<const char*>(p),
        sqlite3_column_bytes(s,n));
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: sqlite_engine DATABASE\n";
        return 1;
    }

    sqlite3* raw = nullptr;
    int rc = sqlite3_open_v2(
        argv[1], &raw, SQLITE_OPEN_READONLY, nullptr);

    std::unique_ptr<sqlite3,
        decltype(&sqlite3_close)>
        db(raw, sqlite3_close);

    if (rc != SQLITE_OK)
        return 1;

    try {
        EvidenceGraph graph;
        std::vector<Observation> observations;
        std::vector<std::pair<
            std::string,std::string>> dependencies;

        int contradictions = 0;

        if (sqlite3_exec(raw, "BEGIN", nullptr,
                         nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error(sqlite3_errmsg(raw));

        query(raw,
            "SELECT id,sha256,source,stance "
            "FROM evidence ORDER BY id",
            [&](sqlite3_stmt* s) {
                Evidence e{
                    field(s,0), field(s,1), field(s,2)
                };

                graph.add(e);

                observations.push_back({
                    e.id, e.sha256, e.source,
                    sqlite3_column_int(s,3)
                });
            });

        query(raw,
            "SELECT origin,target,kind FROM relations",
            [&](sqlite3_stmt* s) {
                auto a = field(s,0);
                auto b = field(s,1);
                auto k = field(s,2);

                if (k == "depends_on") {
                    graph.link(a,b,Relation::DependsOn);
                    dependencies.emplace_back(a,b);
                } else if (k == "contradicts") {
                    if (graph.link(a,b,Relation::Contradicts))
                        ++contradictions;
                } else if (k == "supports") {
                    graph.link(a,b,Relation::Supports);
                } else {
                    throw std::runtime_error(
                        "Unknown relation");
                }
            });

        auto result = evaluate(
            observations, dependencies);

        std::cout
            << "MEDUSA NEURAL ENGINE v0.3\n"
            << "SQLite: READ_ONLY\n"
            << "Nodes: " << graph.size() << '\n'
            << "Relations: " << graph.relations() << '\n'
            << "Groups: " << result.groups << '\n'
            << "Support: " << result.support << '\n'
            << "Oppose: " << result.oppose << '\n'
            << "Mixed: " << result.mixed << '\n'
            << "Unresolved: " << result.unresolved << '\n'
            << "Contradictions: " << contradictions << '\n'
            << "Decision: HUMAN_REVIEW\n";

    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << '\n';
        return 1;
    }
}

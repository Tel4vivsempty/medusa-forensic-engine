#pragma once
#include <algorithm>
#include <cassert>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

struct Evidence {
    std::string id, sha256, source;
};

enum class Relation {
    Supports,
    Contradicts,
    DependsOn
};

class EvidenceGraph {
    std::map<std::string, Evidence> nodes;

    std::set<std::tuple<
        std::string, std::string, Relation
    >> edges;

public:
    void add(const Evidence& e) {
        if (e.id.empty() || e.source.empty() ||
            e.sha256.size() != 64 ||
            e.sha256.find_first_not_of(
                "0123456789abcdef"
            ) != std::string::npos)
            throw std::invalid_argument(
                "Invalid evidence");

        if (!nodes.emplace(e.id, e).second)
            throw std::invalid_argument(
                "Duplicate ID");
    }

    bool link(std::string a,
              std::string b, Relation r) {

        if (a == b || !nodes.count(a) ||
            !nodes.count(b))
            throw std::invalid_argument(
                "Invalid relation");

        if (r == Relation::Contradicts && b < a)
            std::swap(a, b);

        return edges.emplace(a, b, r).second;
    }

    std::vector<std::string> duplicates(
        const std::string& id) const {

        const auto& e = nodes.at(id);
        std::vector<std::string> result;

        for (const auto& [key, item] : nodes)
            if (key != id &&
                item.sha256 == e.sha256)
                result.push_back(key);

        return result;
    }


    const auto& all_nodes() const {
        return nodes;
    }

    const auto& all_edges() const {
        return edges;
    }

    std::size_t size() const {
        return nodes.size();
    }

    std::size_t relations() const {
        return edges.size();
    }
};

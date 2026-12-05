#pragma once
#include <cassert>
#include <iostream>
#include <map>
#include <numeric>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

struct Observation {
    std::string id, hash, source;
    int stance; // +1 apoyo, -1 oposición, 0 neutral
};

struct Summary {
    int groups = 0, support = 0, oppose = 0;
    int mixed = 0, unresolved = 0;
};

inline Summary evaluate(
    const std::vector<Observation>& v,
    const std::vector<std::pair<std::string,
    std::string>>& dependencies = {}) {

    std::vector<size_t> parent(v.size());
    std::iota(parent.begin(), parent.end(), 0);

    auto root = [&](size_t i) {
        while (parent[i] != i) {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        return i;
    };

    auto join = [&](size_t a, size_t b) {
        parent[root(a)] = root(b);
    };

    std::map<std::string, size_t> ids, hashes, sources;

    for (size_t i = 0; i < v.size(); ++i) {
        const auto& e = v[i];

        if (e.id.empty() || e.hash.size() != 64 ||
            e.hash.find_first_not_of(
                "0123456789abcdef") != std::string::npos ||
            e.stance < -1 || e.stance > 1 ||
            !ids.emplace(e.id, i).second)
            throw std::invalid_argument(
                "Invalid observation");

        auto h = hashes.emplace(e.hash, i);
        if (!h.second)
            join(i, h.first->second);

        if (!e.source.empty()) {
            auto s = sources.emplace(e.source, i);
            if (!s.second)
                join(i, s.first->second);
        }
    }

    for (const auto& [a, b] : dependencies)
        join(ids.at(a), ids.at(b));

    struct Group {
        bool yes=false, no=false, unknown=false;
    };

    std::map<size_t, Group> groups;

    for (size_t i = 0; i < v.size(); ++i) {
        auto& g = groups[root(i)];
        g.yes |= v[i].stance == 1;
        g.no |= v[i].stance == -1;
        g.unknown |= v[i].source.empty();
    }

    Summary out;
    out.groups = static_cast<int>(groups.size());

    for (const auto& entry : groups) {
        const auto& g = entry.second;

        if (g.yes && g.no)
            ++out.mixed;
        else if (g.unknown || (!g.yes && !g.no))
            ++out.unresolved;
        else if (g.yes)
            ++out.support;
        else
            ++out.oppose;
    }

    return out;
}

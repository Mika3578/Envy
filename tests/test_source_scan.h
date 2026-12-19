//
// test_source_scan.h
//
// Helpers for tests that pin a production source contract which cannot be
// exercised without the MFC application (lock scopes, forbidden calls).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace test_source_scan
{

// Removes comments and the contents of string and character literals, so a
// contract check only matches code. Newlines are kept.
inline std::string StripCommentsAndStrings(const std::string& source)
{
	std::string out;
	out.reserve(source.size());
	enum class State
	{
		Code,
		LineComment,
		BlockComment,
		StringLit,
		StringEscape,
		CharLit,
		CharEscape
	};
	State state = State::Code;
	for (std::size_t i = 0; i < source.size(); ++i)
	{
		const char c = source[i];
		const char next = (i + 1 < source.size()) ? source[i + 1] : '\0';
		switch (state)
		{
		case State::Code:
			if (c == '/' && next == '/')
			{
				state = State::LineComment;
				++i;
			}
			else if (c == '/' && next == '*')
			{
				state = State::BlockComment;
				++i;
			}
			else if (c == '"')
				state = State::StringLit;
			else if (c == '\'')
				state = State::CharLit;
			else
				out.push_back(c);
			break;
		case State::LineComment:
			if (c == '\n')
			{
				out.push_back(c);
				state = State::Code;
			}
			break;
		case State::BlockComment:
			if (c == '*' && next == '/')
			{
				state = State::Code;
				++i;
			}
			else if (c == '\n')
				out.push_back(c);
			break;
		case State::StringLit:
			if (c == '\\')
				state = State::StringEscape;
			else if (c == '"')
				state = State::Code;
			break;
		case State::StringEscape:
			state = State::StringLit;
			break;
		case State::CharLit:
			if (c == '\\')
				state = State::CharEscape;
			else if (c == '\'')
				state = State::Code;
			break;
		case State::CharEscape:
			state = State::CharLit;
			break;
		}
	}
	return out;
}

inline std::string ReadFile(const std::filesystem::path& path)
{
	std::ifstream in(path, std::ios::binary);
	if (!in)
		return {};
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// Directory of the production sources, from a file in tests/ or tests/modules/.
inline std::filesystem::path EnvyDir(const char* testFile)
{
	std::filesystem::path dir = std::filesystem::path(testFile).parent_path();
	if (dir.filename() == "modules")
		dir = dir.parent_path();
	return dir.parent_path() / "Envy";
}

// Index of the brace that closes the one at open, or npos.
inline std::size_t MatchBrace(const std::string& source, std::size_t open)
{
	int depth = 0;
	for (std::size_t i = open; i < source.size(); ++i)
	{
		if (source[i] == '{')
			++depth;
		else if (source[i] == '}')
		{
			--depth;
			if (depth == 0)
				return i;
		}
	}
	return std::string::npos;
}

// Brace-matched body of the first function whose text starts with signature.
inline std::string ExtractFunctionBody(const std::string& source, const std::string& signature)
{
	const std::size_t sig = source.find(signature);
	if (sig == std::string::npos)
		return {};
	const std::size_t open = source.find('{', sig);
	if (open == std::string::npos)
		return {};
	const std::size_t close = MatchBrace(source, open);
	if (close == std::string::npos)
		return {};
	return source.substr(open, close - open + 1);
}

} // namespace test_source_scan

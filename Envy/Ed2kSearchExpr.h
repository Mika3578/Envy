//
// Ed2kSearchExpr.h
//
// Classic ED2K server-search Boolean tree for CQuerySearch::ToEDPacket.
// Kad keyword search does not use this grammar.
//
// Wire reference (eMule Community Parser.y / Scanner.l, aMule SearchPacketWriter):
//   Prefix tree. Boolean node: 0x00 then operator AND 0x00, OR 0x01, NOT 0x02.
//   Filename term: 0x01 then length-prefixed string.
//   Precedence, highest first: NOT, OR, AND. Adjacent terms are implicit AND.
//   Operators are AND, OR, and NOT, matched case-insensitively because
//   CQuerySearch::BuildWordList lowercases m_sSearch before ToEDPacket.
//   A leading '-' is NOT. Quote an operator word to search for it as text.
//   Quoted phrases stay one term. Unquoted '@' attributes are rejected here;
//   Envy size and type filters stay on the existing structured packet fields.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <cstdint>
#include <string>
#include <vector>

constexpr size_t ED2K_SEARCH_EXPR_MAX_INPUT = 1024;
constexpr size_t ED2K_SEARCH_EXPR_MAX_TERM = 250;
constexpr size_t ED2K_SEARCH_EXPR_MAX_NODES = 64;
constexpr int ED2K_SEARCH_EXPR_MAX_DEPTH = 16;

// A file-type constraint is part of the tree and does not change its
// envelope. OP_GLOBSEARCHREQ3 needs a separate capability tag set.
constexpr uint8_t Ed2kSearchTreeOpcode(bool udp, uint32_t serverFlags) noexcept
{
	if (!udp)
		return 0x16;
	constexpr uint32_t extendedGetFiles = 0x00000002;
	return (serverFlags & extendedGetFiles) != 0 ? 0x92 : 0x98;
}

// CQuerySearch::Match uses inclusive bounds. ED2K's strict comparisons
// encode [lo, hi] as (> lo - 1) AND (< hi + 1). Each bound adds one
// prefix AND, leaving the final operand for the name/type subtree.
template<typename TWriter>
inline bool Ed2kWriteSizePrefix(TWriter& writer, uint64_t lo, uint64_t hi, bool largeFiles)
{
	if (lo > hi || lo == UINT64_MAX || (!largeFiles && lo > UINT32_MAX))
		return false;

	const auto writeBound = [&](uint64_t value, uint8_t comparison)
	{
		writer.WriteByte(0);
		writer.WriteByte(0);
		const bool wide = value > UINT32_MAX;
		writer.WriteByte(wide ? 8 : 3);
		const unsigned bits = wide ? 64 : 32;
		for (unsigned shift = 0; shift < bits; shift += 8)
			writer.WriteByte(static_cast<uint8_t>(value >> shift));
		writer.WriteByte(comparison);
		writer.WriteByte(1);
		writer.WriteByte(0);
		writer.WriteByte(2); // FT_FILESIZE
	};

	if (lo)
		writeBound(lo - 1, 1);
	// A maximum covering the server's entire domain needs no filter.
	if (hi < (largeFiles ? UINT64_MAX : UINT32_MAX))
		writeBound(hi + 1, 2);
	return true;
}

enum class Ed2kSearchNodeKind : uint8_t
{
	Term = 0,
	And = 1,
	Or = 2,
	Not = 3
};

struct Ed2kSearchNode
{
	Ed2kSearchNodeKind kind = Ed2kSearchNodeKind::Term;
	std::string term;
	int left = -1;
	int right = -1;
};

struct Ed2kSearchExpr
{
	std::vector<Ed2kSearchNode> nodes;
	int root = -1;
};

enum class Ed2kSearchTok : uint8_t
{
	End = 0,
	Term = 1,
	And = 2,
	Or = 3,
	Not = 4,
	LParen = 5,
	RParen = 6
};

struct Ed2kSearchToken
{
	Ed2kSearchTok kind = Ed2kSearchTok::End;
	std::string text;
};

inline bool Ed2kSearchWordEq(const std::string& word, const char* pszUpper)
{
	size_t i = 0;
	for (; pszUpper[i] != '\0'; ++i)
	{
		if (i >= word.size())
			return false;
		unsigned char ch = static_cast<unsigned char>(word[i]);
		if (ch >= 'a' && ch <= 'z')
			ch = static_cast<unsigned char>(ch - 'a' + 'A');
		if (ch != static_cast<unsigned char>(pszUpper[i]))
			return false;
	}
	return i == word.size();
}

inline bool Ed2kSearchIsBreak(unsigned char ch)
{
	return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
	       ch == '"' || ch == '(' || ch == ')' || ch == '<' || ch == '>' || ch == '=';
}

inline bool Ed2kSearchLex(const char* psz, size_t nLen, std::vector<Ed2kSearchToken>& tokens)
{
	tokens.clear();
	if (!psz || nLen == 0 || nLen > ED2K_SEARCH_EXPR_MAX_INPUT)
		return false;

	size_t i = 0;
	while (i < nLen)
	{
		const unsigned char ch = static_cast<unsigned char>(psz[i]);
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
		{
			++i;
			continue;
		}
		if (ch == '(')
		{
			tokens.push_back({ Ed2kSearchTok::LParen, {} });
			++i;
			continue;
		}
		if (ch == ')')
		{
			tokens.push_back({ Ed2kSearchTok::RParen, {} });
			++i;
			continue;
		}
		if (ch == '-')
		{
			tokens.push_back({ Ed2kSearchTok::Not, {} });
			++i;
			continue;
		}
		if (ch == '"')
		{
			++i;
			std::string term;
			bool closed = false;
			while (i < nLen)
			{
				const unsigned char c = static_cast<unsigned char>(psz[i++]);
				if (c == '"')
				{
					closed = true;
					break;
				}
				if (c == '\n' || c == '\r')
					return false;
				if (c == '\\' && i < nLen)
				{
					const unsigned char esc = static_cast<unsigned char>(psz[i++]);
					if (esc == 'n')
						term.push_back('\n');
					else if (esc == 't')
						term.push_back('\t');
					else if (esc == 'r')
						term.push_back('\r');
					else
						term.push_back(static_cast<char>(esc));
				}
				else
					term.push_back(static_cast<char>(c));
				if (term.size() > ED2K_SEARCH_EXPR_MAX_TERM)
					return false;
			}
			if (!closed || term.empty())
				return false;
			tokens.push_back({ Ed2kSearchTok::Term, term });
			continue;
		}

		const size_t start = i;
		while (i < nLen && !Ed2kSearchIsBreak(static_cast<unsigned char>(psz[i])))
			++i;
		if (i == start)
			return false;
		std::string word(psz + start, i - start);
		if (word.size() > ED2K_SEARCH_EXPR_MAX_TERM)
			return false;
		if (Ed2kSearchWordEq(word, "AND"))
			tokens.push_back({ Ed2kSearchTok::And, {} });
		else if (Ed2kSearchWordEq(word, "OR"))
			tokens.push_back({ Ed2kSearchTok::Or, {} });
		else if (Ed2kSearchWordEq(word, "NOT"))
			tokens.push_back({ Ed2kSearchTok::Not, {} });
		else if (!word.empty() && word[0] == '@')
			return false;
		else
			tokens.push_back({ Ed2kSearchTok::Term, word });
	}

	tokens.push_back({ Ed2kSearchTok::End, {} });
	return tokens.size() > 1;
}

struct Ed2kSearchParser
{
	const std::vector<Ed2kSearchToken>* tokens = nullptr;
	size_t pos = 0;
	Ed2kSearchExpr* expr = nullptr;

	const Ed2kSearchToken& Peek() const
	{
		return (*tokens)[pos];
	}

	bool Accept(Ed2kSearchTok kind)
	{
		if (Peek().kind != kind)
			return false;
		++pos;
		return true;
	}

	int AddNode(Ed2kSearchNode node)
	{
		if (expr->nodes.size() >= ED2K_SEARCH_EXPR_MAX_NODES)
			return -1;
		expr->nodes.push_back(node);
		return static_cast<int>(expr->nodes.size() - 1);
	}

	int ParseAnd(int depth);
	int ParseOr(int depth);
	int ParseNot(int depth);
	int ParsePrimary(int depth);
};

inline int Ed2kSearchParser::ParsePrimary(int depth)
{
	if (depth > ED2K_SEARCH_EXPR_MAX_DEPTH)
		return -1;
	if (Accept(Ed2kSearchTok::LParen))
	{
		const int inner = ParseAnd(depth + 1);
		if (inner < 0 || !Accept(Ed2kSearchTok::RParen))
			return -1;
		return inner;
	}
	if (Peek().kind != Ed2kSearchTok::Term)
		return -1;
	Ed2kSearchNode node;
	node.kind = Ed2kSearchNodeKind::Term;
	node.term = Peek().text;
	++pos;
	return AddNode(node);
}

inline int Ed2kSearchParser::ParseNot(int depth)
{
	int left = ParsePrimary(depth);
	if (left < 0)
		return -1;
	while (Peek().kind == Ed2kSearchTok::Not)
	{
		++pos;
		const int right = ParsePrimary(depth);
		if (right < 0)
			return -1;
		Ed2kSearchNode node;
		node.kind = Ed2kSearchNodeKind::Not;
		node.left = left;
		node.right = right;
		left = AddNode(node);
		if (left < 0)
			return -1;
	}
	return left;
}

inline int Ed2kSearchParser::ParseOr(int depth)
{
	int left = ParseNot(depth);
	if (left < 0)
		return -1;
	while (Peek().kind == Ed2kSearchTok::Or)
	{
		++pos;
		const int right = ParseNot(depth);
		if (right < 0)
			return -1;
		Ed2kSearchNode node;
		node.kind = Ed2kSearchNodeKind::Or;
		node.left = left;
		node.right = right;
		left = AddNode(node);
		if (left < 0)
			return -1;
	}
	return left;
}

inline int Ed2kSearchParser::ParseAnd(int depth)
{
	int left = ParseOr(depth);
	if (left < 0)
		return -1;
	for (;;)
	{
		const Ed2kSearchTok next = Peek().kind;
		const bool explicitAnd = next == Ed2kSearchTok::And;
		const bool implicitAnd =
		    next == Ed2kSearchTok::Term ||
		    next == Ed2kSearchTok::LParen ||
		    next == Ed2kSearchTok::Not;
		if (!explicitAnd && !implicitAnd)
			break;
		if (explicitAnd)
			++pos;
		const int right = ParseOr(depth);
		if (right < 0)
			return -1;
		Ed2kSearchNode node;
		node.kind = Ed2kSearchNodeKind::And;
		node.left = left;
		node.right = right;
		left = AddNode(node);
		if (left < 0)
			return -1;
	}
	return left;
}

inline bool Ed2kParseSearchExpr(const char* psz, size_t nLen, Ed2kSearchExpr& expr)
{
	expr = Ed2kSearchExpr{};
	std::vector<Ed2kSearchToken> tokens;
	if (!Ed2kSearchLex(psz, nLen, tokens))
		return false;

	Ed2kSearchParser parser;
	parser.tokens = &tokens;
	parser.expr = &expr;
	const int root = parser.ParseAnd(1);
	if (root < 0 || parser.Peek().kind != Ed2kSearchTok::End)
	{
		expr = Ed2kSearchExpr{};
		return false;
	}
	expr.root = root;
	return true;
}

template<typename TWriter>
inline bool Ed2kWriteSearchNode(const Ed2kSearchExpr& expr, int index, TWriter& writer, int depth)
{
	if (index < 0 || static_cast<size_t>(index) >= expr.nodes.size())
		return false;
	// Parenthesis nesting is limited while parsing. Encoding walks the
	// left-associative operator spine, which can be deeper than that nest.
	if (depth > static_cast<int>(ED2K_SEARCH_EXPR_MAX_NODES))
		return false;

	const Ed2kSearchNode& node = expr.nodes[static_cast<size_t>(index)];
	if (node.kind == Ed2kSearchNodeKind::Term)
	{
		if (node.term.empty() || node.term.size() > ED2K_SEARCH_EXPR_MAX_TERM)
			return false;
		writer.WriteTerm(node.term);
		return true;
	}

	writer.WriteByte(0);
	if (node.kind == Ed2kSearchNodeKind::And)
		writer.WriteByte(0x00);
	else if (node.kind == Ed2kSearchNodeKind::Or)
		writer.WriteByte(0x01);
	else if (node.kind == Ed2kSearchNodeKind::Not)
		writer.WriteByte(0x02);
	else
		return false;

	return Ed2kWriteSearchNode(expr, node.left, writer, depth + 1) &&
	       Ed2kWriteSearchNode(expr, node.right, writer, depth + 1);
}

template<typename TWriter>
inline bool Ed2kWriteSearchExpr(const Ed2kSearchExpr& expr, TWriter& writer)
{
	if (expr.root < 0)
		return false;
	return Ed2kWriteSearchNode(expr, expr.root, writer, 1);
}

struct Ed2kSearchByteWriter
{
	std::vector<uint8_t>& out;

	void WriteByte(uint8_t value)
	{
		out.push_back(value);
	}

	void WriteTerm(const std::string& term)
	{
		out.push_back(1);
		const uint16_t nLen = static_cast<uint16_t>(term.size());
		out.push_back(static_cast<uint8_t>(nLen & 0xFF));
		out.push_back(static_cast<uint8_t>((nLen >> 8) & 0xFF));
		out.insert(out.end(), term.begin(), term.end());
	}
};

inline bool Ed2kEncodeSearchExprUtf8(const Ed2kSearchExpr& expr, std::vector<uint8_t>& out)
{
	out.clear();
	Ed2kSearchByteWriter writer{ out };
	return Ed2kWriteSearchExpr(expr, writer);
}

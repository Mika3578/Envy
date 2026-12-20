//
// test_source_scan_helpers.cpp
//
// Self-tests for tests/test_source_scan.h, the helpers behind the source
// contract tests: comments and string contents must never reach the code a
// contract check matches.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../test_source_scan.h"

#include <string>

namespace
{

using test_source_scan::ExtractFunctionBody;
using test_source_scan::StripCommentsAndStrings;

bool TestStripsCommentsAndStrings()
{
	const std::string out = StripCommentsAndStrings(
		"a(); // Clear()\n"
		"/* Clear() { */ b();\n"
		"c(\"Clear() {\", '{');\n");
	return out.find("Clear") == std::string::npos && out.find('{') == std::string::npos &&
		out.find("a();") != std::string::npos && out.find("b();") != std::string::npos &&
		out.find("c(") != std::string::npos;
}

bool TestStripsRawStrings()
{
	const std::string out = StripCommentsAndStrings(
		"x(R\"(Clear() { \" })\");\n"
		"y(u8R\"tag(a)\" } Clear())tag\");\n"
		"z();\n");
	return out.find("Clear") == std::string::npos && out.find('{') == std::string::npos &&
		out.find('}') == std::string::npos && out.find("z();") != std::string::npos;
}

bool TestKeepsIdentifierEndingInR()
{
	// FOOR"..." is not a raw string: an ordinary literal follows the macro.
	const std::string out = StripCommentsAndStrings("FOOR\"(x\" q();\n");
	return out.find("FOOR") != std::string::npos && out.find("q();") != std::string::npos;
}

bool TestExtractFunctionBodyIgnoresBracesInLiterals()
{
	const std::string source = StripCommentsAndStrings(
		"void F()\n{\n\tg(R\"(})\");\n\th(\"}\");\n\tk();\n}\nvoid G() { m(); }\n");
	const std::string body = ExtractFunctionBody(source, "void F()");
	return body.find("k();") != std::string::npos && body.find("m();") == std::string::npos;
}

} // namespace

void register_source_scan_helper_tests(TestSuite& suite)
{
	suite.add_test("source scan: strips comments and string contents", TestStripsCommentsAndStrings);
	suite.add_test("source scan: strips raw string contents", TestStripsRawStrings);
	suite.add_test("source scan: identifier ending in R is not a raw string", TestKeepsIdentifierEndingInR);
	suite.add_test("source scan: function body ignores braces in literals", TestExtractFunctionBodyIgnoresBracesInLiterals);
}

ENVY_REGISTER_TEST_MODULE(register_source_scan_helper_tests);

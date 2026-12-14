"""The JavaScript inside `.vue`, `.svelte`, `.astro` and `.html` files (#154)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import SourceFile
from zero_token_guard.detectors.javascript.detector import JavaScriptRulesDetector
from zero_token_guard.detectors.javascript.embedded import code_of


def found(text, name):
    detector = JavaScriptRulesDetector()
    assert detector.handles(Path(name))
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


def test_the_code_keeps_its_lines():
    text = "<template>\n  <p>{{ a }}</p>\n</template>\n<script setup>\nconst a = 1;\n</script>\n"
    code = code_of(text, ".vue")
    assert code.count("\n") == text.count("\n")
    assert code.splitlines()[4] == "const a = 1;"
    assert "template" not in code and "<p>" not in code


VUE = """<template>
  <p>{{ result }}</p>
</template>

<script setup lang="ts">
const props = defineProps<{ code: string }>();
const result = eval(props.code);
</script>
"""


def test_a_vue_component():
    assert found(VUE, "App.vue") == [("ZTG-JS-001", 7)]


def test_a_script_of_an_html_page():
    text = """<!doctype html>
<html>
<body>
  <p id="name"></p>
  <script>
    document.getElementById('name').innerHTML = location.hash.slice(1);
  </script>
</body>
</html>
"""
    assert found(text, "index.html") == [("ZTG-JS-002", 6)]
    assert found(text.replace("innerHTML", "textContent"), "index.html") == []


@pytest.mark.parametrize(
    "opening",
    [
        '<script type="application/json">',
        '<script type="application/ld+json">',
        '<script type="importmap">',
        '<script type="text/template">',
        '<script type="text/x-template" id="row">',
    ],
)
def test_blocks_that_are_not_javascript(opening):
    text = f"<div></div>\n{opening}\neval(location.hash);\n</script>\n"
    assert found(text, "index.html") == []


@pytest.mark.parametrize(
    "opening",
    ["<script>", '<script type="module">', "<script type='text/javascript'>", "<SCRIPT>"],
)
def test_blocks_that_are_javascript(opening):
    text = f"<div></div>\n{opening}\neval(location.hash);\n</script>\n"
    assert found(text.replace("</script>", "</" + opening[1:7] + ">"), "page.htm") == [
        ("ZTG-JS-001", 3)
    ]


def test_scripts_inside_html_comments_are_skipped():
    text = "<!--\n<script>\neval(location.hash);\n</script>\n-->\n"
    assert found(text, "index.html") == []


def test_astro_front_matter_is_code():
    text = """---
const code = Astro.url.searchParams.get("code");
const result = eval(code);
---
<p>{result}</p>
"""
    assert found(text, "Page.astro") == [("ZTG-JS-001", 3)]


# --- directives that insert HTML --------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ('<div v-html="post.body"></div>', "Post.vue"),
        ("<div v-html='post.body'></div>", "Post.vue"),
        ('<div :innerHTML="post.body"></div>', "Post.vue"),
        ('<div v-bind:inner-html="post.body"></div>', "Post.vue"),
        ("{@html post.body}", "Post.svelte"),
        ("<p>{@html marked(post.body)}</p>", "Post.svelte"),
        ("<div set:html={post.body} />", "Post.astro"),
        ('<div x-html="post.body"></div>', "post.html"),
        ('<div v-html="post.body"></div>', "post.html"),
    ],
)
def test_directives_that_insert_html(line, name):
    text = f"<div>\n{line}\n</div>\n"
    assert found(text, name) == [("ZTG-JS-002", 2)]


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("<div v-html=\"'<b>Welcome</b>'\"></div>", "Post.vue"),
        ('<div v-html="DOMPurify.sanitize(post.body)"></div>', "Post.vue"),
        ('<div v-text="post.body"></div>', "Post.vue"),
        ("<p>{post.body}</p>", "Post.svelte"),
        ('{@html "<b>Welcome</b>"}', "Post.svelte"),
        ("{@html DOMPurify.sanitize(post.body)}", "Post.svelte"),
        ("<!-- {@html post.body} -->", "Post.svelte"),
        ('<div set:html="<b>Welcome</b>" />', "Post.astro"),
        ("<div set:text={post.body} />", "Post.astro"),
        ("<p>{@html post.body}</p>", "post.html"),  # not Svelte: plain text in a page
    ],
)
def test_directives_that_are_safe(line, name):
    assert found(f"<div>\n{line}\n</div>\n", name) == []


def test_a_directive_with_braces_and_strings():
    text = '<div>\n{@html render({ text: post.body, close: "}" })}\n</div>\n'
    assert found(text, "Post.svelte") == [("ZTG-JS-002", 2)]


@pytest.mark.parametrize(
    "text",
    ["", "<template></template>", "{@html", "<script>", "<div set:html=", "---\n---\n"],
)
@pytest.mark.parametrize("name", ["a.vue", "a.svelte", "a.astro", "a.html"])
def test_broken_files(text, name):
    assert found(text, name) == []

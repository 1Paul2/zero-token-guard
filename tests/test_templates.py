"""Output that HTML templates insert without escaping it (#155)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import SourceFile, TemplatesDetector

HIGH, MEDIUM = "ZTG-TPL-001", "ZTG-TPL-002"


def found(text, name):
    detector = TemplatesDetector()
    assert detector.handles(Path(name))
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("<p>{{ comment.text | safe }}</p>", "comment.html"),
        ("<p>{{ comment.text|safe }}</p>", "comment.jinja2"),
        ("<p>{{- comment.text|safe -}}</p>", "comment.j2"),
        ("<p>{{ comment.text|safe|truncatewords_html:10 }}</p>", "comment.html"),
        ("<p>{{ comment.text|raw }}</p>", "comment.twig"),
        ("<p>{{ comment.text | safe }}</p>", "comment.njk"),
        ("<p>{{{ comment.text }}}</p>", "comment.hbs"),
        ("<p>{{{~ comment.text ~}}}</p>", "comment.handlebars"),
        ("<p>{{& comment.text }}</p>", "comment.mustache"),
        ("<p><%- comment.text %></p>", "comment.ejs"),
        ("<p>{!! $comment->text !!}</p>", "comment.blade.php"),
        ("<p><%= raw @comment.text %></p>", "comment.html.erb"),
        ("<p><%= raw(@comment.text) %></p>", "comment.html.erb"),
        ("<p><%= @comment.text.html_safe %></p>", "comment.erb"),
        ("<p><%== @comment.text %></p>", "comment.html.erb"),
    ],
)
def test_values_inserted_without_escaping(line, name):
    assert found(f"<div>\n{line}\n</div>\n", name) == [(HIGH, 2)]


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("<p>{{ comment.text }}</p>", "comment.html"),
        ("<p>{{ comment.text|escape|safe }}</p>", "comment.html"),
        ("<p>{{ comment.text|bleach|safe }}</p>", "comment.html"),
        ("<script>const data = {{ data|tojson|safe }};</script>", "page.html"),
        ("<p>{{ '<br>'|safe }}</p>", "page.html"),
        ("{# {{ comment.text|safe }} #}", "page.html"),
        ("<!-- {{ comment.text|safe }} -->", "page.html"),
        ("<p>{{ comment.text }}</p>", "comment.hbs"),
        ("{{!-- {{{ comment.text }}} --}}", "comment.hbs"),
        ("<p><%= comment.text %></p>", "comment.ejs"),
        ("<%- include('header', { title: title }) %>", "comment.ejs"),
        ("<%# <%- comment.text %> %>", "comment.ejs"),
        ("<p><%- escapeHtml(comment.text) %></p>", "comment.ejs"),
        ("<p>{{ $comment->text }}</p>", "comment.blade.php"),
        ("<p>{!! e($comment->text) !!}</p>", "comment.blade.php"),
        ("{{-- {!! $comment->text !!} --}}", "comment.blade.php"),
        ("<p><%= @comment.text %></p>", "comment.html.erb"),
        ("<p><%= sanitize @comment.text %></p>", "comment.html.erb"),
    ],
)
def test_values_that_are_escaped(line, name):
    assert found(f"<div>\n{line}\n</div>\n", name) == []


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("{{ post.body_html|safe }}", "post.html"),
        ("{{ page.content|safe }}", "post.html"),
        ("{{ post.body|markdown|safe }}", "post.html"),
        ("{{ user.summary|to_markdown|safe }}", "post.html"),
        ("{{ field.help_text|safe }}", "form.html"),
        ("{{ site.footer|safe }}", "base.html"),
        ("{{{ body }}}", "layout.hbs"),
        ("<%- body %>", "layout.ejs"),
        ("{!! $post->body_html !!}", "post.blade.php"),
    ],
)
def test_prepared_html_has_medium_severity(line, name):
    assert found(f"<div>\n{line}\n</div>\n", name) == [(MEDIUM, 2)]


def test_autoescape_off_around_html():
    text = "<ul>\n{% autoescape off %}\n<li>{{ item }}</li>\n{% endautoescape %}\n</ul>\n"
    assert found(text, "list.html") == [(HIGH, 2)]
    assert found(text.replace("off", "false"), "list.html") == [(HIGH, 2)]


def test_autoescape_off_around_plain_text():
    text = "{% autoescape off %}\nHello {{ user.name }},\nReset: {{ link }}\n{% endautoescape %}\n"
    assert found(text, "reset_email.html") == []


def test_lines_of_a_longer_template():
    text = """{% extends "base.html" %}
{% block content %}
  <h1>{{ post.title }}</h1>
  <div>{{ post.body|safe }}</div>
  <footer>{{ site.footer|safe }}</footer>
{% endblock %}
"""
    assert found(text, "post.html") == [(HIGH, 4), (MEDIUM, 5)]


def test_the_message_shows_the_value():
    text = "<p>{{ comment.text|safe }}</p>"
    [finding] = TemplatesDetector().scan(SourceFile(Path("c.html"), text))
    assert finding.message == "Template output without escaping: comment.text"


@pytest.mark.parametrize(
    "name", ["app.js", "app.py", "page.vue", "notes.txt", "index.php", "README.md"]
)
def test_other_files_are_not_read(name):
    assert not TemplatesDetector().handles(Path(name))


@pytest.mark.parametrize("text", ["", "{{", "{{{", "<%-", "{!!", "{% autoescape off %}", "}}"])
@pytest.mark.parametrize("name", ["a.html", "a.hbs", "a.ejs", "a.blade.php", "a.erb"])
def test_broken_templates(text, name):
    assert found(text, name) == []

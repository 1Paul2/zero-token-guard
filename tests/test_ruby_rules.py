"""The rules for Ruby (#166)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import RubyRulesDetector, SourceFile

SQL, XSS, COMMAND, CODE, REFLECTION, DESERIALIZATION, PATH = (f"ZTG-RB-{n:03}" for n in range(1, 8))
SSRF, REDIRECT, PERMIT, CSRF, TLS, PASSWORD, TOKEN = (f"ZTG-RB-{n:03}" for n in range(8, 15))


def ids(code, name="app/controllers/items_controller.rb"):
    return [f.rule_id for f in RubyRulesDetector().scan(SourceFile(Path(name), code))]


def action(body):
    lines = "\n".join("    " + line for line in body.split("\n"))
    return ids(f"class ItemsController < ApplicationController\n  def show\n{lines}\n  end\nend\n")


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ("""@items = Item.where("name LIKE '%#{params[:q]}%'")""", SQL),
        ("""@items = Item.where("id = " + params[:id])""", SQL),
        ("@items = Item.order(params[:sort])", SQL),
        ("""@items = Item.find_by_sql("SELECT * FROM items WHERE a = '#{params[:a]}'")""", SQL),
        ("q = params[:q]\nsql = \"SELECT * FROM items WHERE a = '#{q}'\"\nDB.query(sql)", SQL),
        ("""@items = Item.select("#{params[:column]}, id")""", SQL),
        ("""flash[:notice] = "Hi #{params[:name]}".html_safe""", XSS),
        ("render html: raw(params[:html])", XSS),
        ("""system "tar -czf #{params[:name]}.tgz files\"""", COMMAND),
        ("""output = `git log #{params[:ref]}`""", COMMAND),
        ("""Open3.capture3("convert #{params[:file]} out.png")""", COMMAND),
        ("""system("sh", "-c", "ls #{params[:dir]}")""", COMMAND),
        ("open(params[:url]).read", COMMAND),
        ("eval(params[:code])", CODE),
        ("render inline: params[:template]", CODE),
        ("@item.send(params[:field])", REFLECTION),
        ("Object.const_get(params[:kind]).new", REFLECTION),
        ("params[:model].constantize.find(1)", REFLECTION),
        ("Marshal.load(Base64.decode64(cookies[:prefs]))", DESERIALIZATION),
        ("YAML.unsafe_load(request.body.read)", DESERIALIZATION),
        ('File.read("/srv/files/#{params[:name]}")', PATH),
        ("send_file params[:path]", PATH),
        ("FileUtils.rm_rf(Rails.root.join('tmp', params[:dir]))", PATH),
        ("Net::HTTP.get_response(URI.parse(params[:url]))", SSRF),
        ("Faraday.get(params[:url])", SSRF),
        ("redirect_to params[:next]", REDIRECT),
        ("redirect_to(params[:next], allow_other_host: true)", REDIRECT),
        ("@item.update(params.require(:item).permit!)", PERMIT),
    ],
)
def test_dangerous(body, rule):
    assert rule in action(body)


@pytest.mark.parametrize(
    "body",
    [
        '@items = Item.where("name LIKE ?", "%#{params[:q]}%")',
        "@items = Item.where(name: params[:q])",
        '@items = Item.where("tags.name": params[:tag])',
        "@items = Item.where(column => params[:value])",
        '@items = Item.where("id = #{params[:id].to_i}")',
        "conditions = { id: params[:id] }\n@items = Item.where(conditions)",
        'order = case params[:sort]\n  when "new" then { created_at: :desc }\n'
        "  else { id: :asc }\n  end\n@items = Item.order(order)",
        '@items = Item.order("created_at DESC")',
        '@title = "<b>Items</b>".html_safe',
        'system("tar", "-czf", "#{params[:name]}.tgz", "files")',
        "output = `uptime`",
        'redirect_to "/items/#{params[:id]}"',
        "redirect_to item_path(params[:id])",
        "redirect_to request.referer",
        'redirect_to request.headers["Referer"]',
        "@data = JSON.parse(params[:json])",
        "@config = YAML.safe_load(params[:config])",
        "File.open(params[:file].path)",
        'HTTParty.get("https://api.example.com/items/#{params[:id]}")',
        "@item.update(params.require(:item).permit(:name))",
        "logger.info(\"SELECT * FROM items WHERE a = '#{params[:a]}'\")",
        '# system("rm -rf #{params[:dir]}")',
        "Search.execute(params[:term])",
    ],
)
def test_safe(body):
    assert action(body) == []


def test_parameters_of_methods_are_not_input():
    code = (
        "class Item < ApplicationRecord\n  def self.named(name)\n"
        "    connection.execute(\"SELECT * FROM items WHERE name = '#{name}'\")\n  end\nend\n"
    )
    assert ids(code, "app/models/item.rb") == []


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        (
            "class PaymentsController < ApplicationController\n"
            "  skip_before_action :verify_authenticity_token\nend\n",
            CSRF,
        ),
        ("class PagesController < ApplicationController\n  skip_forgery_protection\nend\n", CSRF),
        ("http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", TLS),
        ("conn = Faraday.new(url, ssl: { verify: false })\n", TLS),
        ("digest = Digest::MD5.hexdigest(password)\n", PASSWORD),
        ("self.api_token = rand(10**12).to_s\n", TOKEN),
        ("@token = Random.new.bytes(16)\n", TOKEN),
    ],
)
def test_settings(code, rule):
    assert rule in ids(code)


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (
            "class Api::ItemsController < ApplicationController\n"
            "  skip_before_action :verify_authenticity_token\nend\n",
            "app/controllers/items.rb",
        ),
        (
            "class ItemsController < ApplicationController\n"
            "  skip_before_action :verify_authenticity_token\nend\n",
            "app/controllers/webhooks/items_controller.rb",
        ),
        (
            "class ItemsController < ApplicationController\n"
            "  skip_before_action :verify_authenticity_token, if: :token?\nend\n",
            "app/a.rb",
        ),
        ("ssl = OpenSSL::SSL::VERIFY_NONE if Rails.env.development?\n", "lib/a.rb"),
        ("mode = verify? ? OpenSSL::SSL::VERIFY_PEER : OpenSSL::SSL::VERIFY_NONE\n", "lib/a.rb"),
        ("return true if mode == OpenSSL::SSL::VERIFY_NONE\n", "lib/a.rb"),
        ("http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", "spec/support/http.rb"),
        ("digest = Digest::SHA256.hexdigest(content)\n", "lib/a.rb"),
        ("delay = rand(5)\n", "lib/a.rb"),
    ],
)
def test_safe_settings(code, name):
    assert ids(code, name) == []

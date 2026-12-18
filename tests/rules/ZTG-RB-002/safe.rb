class PagesController < ApplicationController
  def action
    @bio = "<p>#{ERB::Util.html_escape(params[:bio])}</p>".html_safe
  end
end

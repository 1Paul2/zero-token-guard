class PagesController < ApplicationController
  def action
    @bio = "<p>#{params[:bio]}</p>".html_safe
  end
end

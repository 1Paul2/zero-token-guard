class PagesController < ApplicationController
  def action
    render html: raw(params[:body])
  end
end

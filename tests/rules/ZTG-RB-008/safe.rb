class PreviewController < ApplicationController
  def action
    @body = HTTParty.get("https://api.example.com/items/#{params[:id]}").body
  end
end

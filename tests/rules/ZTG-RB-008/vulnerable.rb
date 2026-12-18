class PreviewController < ApplicationController
  def action
    @body = Net::HTTP.get(URI(params[:url]))
  end
end

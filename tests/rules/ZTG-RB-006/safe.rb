class SessionsController < ApplicationController
  def action
    data = JSON.parse(Base64.decode64(params[:state]))
  end
end

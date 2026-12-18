class SessionsController < ApplicationController
  def action
    data = Marshal.load(Base64.decode64(params[:state]))
  end
end

class SessionsController < ApplicationController
  def action
    redirect_to user_path(params[:id])
  end
end

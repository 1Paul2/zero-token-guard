class SessionsController < ApplicationController
  def action
    redirect_to params[:return_to]
  end
end

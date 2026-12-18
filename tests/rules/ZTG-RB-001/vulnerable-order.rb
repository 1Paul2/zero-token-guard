class UsersController < ApplicationController
  def action
    @users = User.order(params[:sort])
  end
end

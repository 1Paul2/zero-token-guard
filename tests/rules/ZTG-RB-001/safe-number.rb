class UsersController < ApplicationController
  def action
    @users = User.where("age > #{params[:age].to_i}")
  end
end

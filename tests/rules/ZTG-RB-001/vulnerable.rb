class UsersController < ApplicationController
  def action
    @users = User.where("name = '#{params[:name]}'")
  end
end

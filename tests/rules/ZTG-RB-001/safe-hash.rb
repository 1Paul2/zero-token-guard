class UsersController < ApplicationController
  def action
    @users = User.where(name: params[:name]).order(:created_at)
  end
end

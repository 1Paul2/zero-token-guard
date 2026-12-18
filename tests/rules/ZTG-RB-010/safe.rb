class UsersController < ApplicationController
  def action
    @user.update(params.require(:user).permit(:name, :email))
  end
end

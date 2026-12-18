class UsersController < ApplicationController
  def action
    ActiveRecord::Base.connection.execute <<~SQL
      DELETE FROM items WHERE id = #{params[:id]}
    SQL
  end
end

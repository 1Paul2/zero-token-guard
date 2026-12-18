class ItemsController < ApplicationController
  def action
    klass = params[:type].constantize
    klass.create!
  end
end

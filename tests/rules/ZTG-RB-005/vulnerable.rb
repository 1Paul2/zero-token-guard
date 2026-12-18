class ItemsController < ApplicationController
  def action
    @items = Item.all.send(params[:order])
  end
end

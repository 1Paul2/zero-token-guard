class ItemsController < ApplicationController
  def action
    @items = Item.all.public_send({ "new" => :newest, "old" => :oldest }.fetch(params[:order], :newest))
  end
end

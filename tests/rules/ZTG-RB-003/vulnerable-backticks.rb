class ToolsController < ApplicationController
  def action
    output = `ls #{params[:dir]}`
    render plain: output
  end
end

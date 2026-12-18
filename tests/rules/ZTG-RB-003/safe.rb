class ToolsController < ApplicationController
  def action
    system("ping", "-c", "1", params[:host])
  end
end

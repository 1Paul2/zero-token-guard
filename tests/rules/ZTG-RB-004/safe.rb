class CalcController < ApplicationController
  def action
    render plain: (params[:a].to_i + params[:b].to_i).to_s
  end
end

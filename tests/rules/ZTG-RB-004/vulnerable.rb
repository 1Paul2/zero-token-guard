class CalcController < ApplicationController
  def action
    render plain: eval(params[:expression]).to_s
  end
end

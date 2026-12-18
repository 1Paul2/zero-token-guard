class ImportsController < ApplicationController
  def action
    @config = YAML.load(params[:config])
  end
end

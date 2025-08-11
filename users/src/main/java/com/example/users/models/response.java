package com.example.users.models;

public class response {
	private String message;
	private boolean status;
	private int code;
	public String getMessage() {
		return this.message;
	}
	public boolean getStatus() {
		return this.status;
	}
	public int getCode() {
		return this.code;
	}
	public void setMessage(String mensaje) {
		this.message = mensaje;
	}
	public void setStatus(boolean status) {
		this.status = status;
	}
	public void setCode(int codigo) {
		this.code = codigo;
	}
	

}

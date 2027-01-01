/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.config.method;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.core.context.SecurityContextHolder;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
public class PreAuthorizeTests {

	@Configuration(proxyBeanMethods = false)
	@EnableMethodSecurity
	@Import(PreAuthorizeServiceImpl.class)
	static class Config {
	}

	@Autowired
	PreAuthorizeServiceImpl service;

	@AfterEach
	public void cleanup() {
		SecurityContextHolder.clearContext();
	}

	@Test
	public void preAuthorizeAdminRoleDenied() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_USER"));
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.service::preAuthorizeAdminRole);
	}

	@Test
	public void preAuthorizeAdminRoleGranted() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_ADMIN"));
		this.service.preAuthorizeAdminRole();
	}

	@Test
	public void preAuthorizeContactPermissionGranted() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_ADMIN"));
		this.service.contactPermission(new Contact("user"));
	}

	@Test
	public void preAuthorizeContactPermissionDenied() {
		SecurityContextHolder.getContext()
			.setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_ADMIN"));
		assertThatExceptionOfType(AccessDeniedException.class)
			.isThrownBy(() -> this.service.contactPermission(new Contact("admin")));
	}

}

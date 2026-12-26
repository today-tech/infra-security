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

import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.BeansException;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.annotation.Qualifier;
import infra.context.ApplicationContext;
import infra.context.ApplicationContextAware;
import infra.context.ApplicationListener;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.event.AuthenticationSuccessEvent;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.config.TestBusinessBean;
import infra.security.core.AuthenticationException;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;

/**
 * @author Luke Taylor
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration(locations = "classpath:infra/security/config/method-security.xml")
public class InterceptMethodsBeanDefinitionDecoratorTests implements ApplicationContextAware {

	@Autowired
	@Qualifier("target")
	private TestBusinessBean target;

	@Autowired
	@Qualifier("transactionalTarget")
	private TestBusinessBean transactionalTarget;

	@Autowired
	@Qualifier("targetAuthorizationManager")
	private TestBusinessBean targetAuthorizationManager;

	@Autowired
	@Qualifier("transactionalTargetAuthorizationManager")
	private TestBusinessBean transactionalTargetAuthorizationManager;

	@Autowired
	@Qualifier("targetCustomAuthorizationManager")
	private TestBusinessBean targetCustomAuthorizationManager;

	@Autowired
	private AuthorizationManager<MethodInvocation> mockAuthorizationManager;

	private ApplicationContext appContext;

	@BeforeAll
	public static void loadContext() {
		// Set value for placeholder
		System.setProperty("admin.role", "ROLE_ADMIN");
	}

	@AfterEach
	public void clearContext() {
		SecurityContextHolder.clearContext();
	}

	@Test
	public void targetDoesntLoseApplicationListenerInterface() {
		assertThat(this.appContext.getBeansOfType(ApplicationListener.class)).isNotEmpty();
		assertThat(this.appContext.getBeanNamesForType(ApplicationListener.class)).isNotEmpty();
		this.appContext.publishEvent(new AuthenticationSuccessEvent(new TestingAuthenticationToken("user", "")));
		assertThat(this.target).isInstanceOf(ApplicationListener.class);
		assertThat(this.targetAuthorizationManager).isInstanceOf(ApplicationListener.class);
		assertThat(this.targetCustomAuthorizationManager).isInstanceOf(ApplicationListener.class);
	}

	@Test
	public void targetShouldAllowUnprotectedMethodInvocationWithNoContext() {
		this.target.unprotected();
	}

	@Test
	public void targetShouldPreventProtectedMethodInvocationWithNoContext() {
		assertThatExceptionOfType(AuthenticationCredentialsNotFoundException.class)
			.isThrownBy(this.target::doSomething);
	}

	@Test
	public void targetShouldAllowProtectedMethodInvocationWithCorrectRole() {
		UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
				"Password", AuthorityUtils.createAuthorityList("ROLE_USER"));
		SecurityContextHolder.getContext().setAuthentication(token);
		this.target.doSomething();
	}

	@Test
	public void targetShouldPreventProtectedMethodInvocationWithIncorrectRole() {
		UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
				"Password", AuthorityUtils.createAuthorityList("ROLE_SOMEOTHERROLE"));
		SecurityContextHolder.getContext().setAuthentication(token);
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.target::doSomething);
	}

	@Test
	public void transactionalMethodsShouldBeSecured() {
		assertThatExceptionOfType(AuthenticationException.class).isThrownBy(this.transactionalTarget::doSomething);
	}

	@Test
	public void targetAuthorizationManagerShouldAllowUnprotectedMethodInvocationWithNoContext() {
		this.targetAuthorizationManager.unprotected();
	}

	@Test
	public void targetAuthorizationManagerShouldPreventProtectedMethodInvocationWithNoContext() {
		assertThatExceptionOfType(AuthenticationCredentialsNotFoundException.class)
			.isThrownBy(this.targetAuthorizationManager::doSomething);
	}

	@Test
	public void targetAuthorizationManagerShouldAllowProtectedMethodInvocationWithCorrectRole() {
		UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
				"Password", AuthorityUtils.createAuthorityList("ROLE_USER"));
		SecurityContextHolder.getContext().setAuthentication(token);
		this.targetAuthorizationManager.doSomething();
	}

	@Test
	public void targetAuthorizationManagerShouldPreventProtectedMethodInvocationWithIncorrectRole() {
		UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated("Test",
				"Password", AuthorityUtils.createAuthorityList("ROLE_SOMEOTHERROLE"));
		SecurityContextHolder.getContext().setAuthentication(token);
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(this.targetAuthorizationManager::doSomething);
	}

	@Test
	public void transactionalAuthorizationManagerMethodsShouldBeSecured() {
		assertThatExceptionOfType(AuthenticationException.class)
			.isThrownBy(this.transactionalTargetAuthorizationManager::doSomething);
	}

	@Test
	public void targetCustomAuthorizationManagerUsed() {
		given(this.mockAuthorizationManager.authorize(any(), any())).willReturn(new AuthorizationDecision(true));
		this.targetCustomAuthorizationManager.doSomething();
		verify(this.mockAuthorizationManager).authorize(any(), any());
	}

	@Override
	public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
		this.appContext = applicationContext;
	}

}

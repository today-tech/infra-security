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

package infra.security.test.web.mock.setup;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.context.ApplicationContext;
import infra.security.config.annotation.web.configuration.WebSecurityConfiguration;
import infra.test.web.mock.setup.ConfigurableMockMvcBuilder;
import infra.web.Filter;
import infra.web.mock.DefaultMockContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
public class SecurityMockMvcConfigurerTests {

	@Mock
	private Filter filter;

	@Mock
	private Filter beanFilter;

	@Mock
	private ConfigurableMockMvcBuilder<?> builder;

	@Mock
	private ApplicationContext context;

	private DefaultMockContext mockContext;

	@BeforeEach
	void setup() {
		this.mockContext = new DefaultMockContext(this.context);
	}

	@Test
	public void beforeMockMvcCreatedOverrideBean() throws Exception {
		SecurityMockMvcConfigurer configurer = new SecurityMockMvcConfigurer(this.filter);
		configurer.afterConfigurerAdded(this.builder);
		assertThat(configurer.beforeMockMvcCreated(this.builder, this.mockContext)).isNotNull();
		assertFilterAdded(this.filter);
		verify(this.context, never()).getBean(WebSecurityConfiguration.DEFAULT_FILTER_NAME, Filter.class);
	}

	@Test
	public void beforeMockMvcCreatedBean() throws Exception {
		returnFilterBean();
		SecurityMockMvcConfigurer configurer = new SecurityMockMvcConfigurer();
		configurer.afterConfigurerAdded(this.builder);
		configurer.beforeMockMvcCreated(this.builder, this.mockContext);
		assertFilterAdded(this.beanFilter);
	}

	@Test
	public void beforeMockMvcCreatedNoBean() throws Exception {
		SecurityMockMvcConfigurer configurer = new SecurityMockMvcConfigurer(this.filter);
		configurer.afterConfigurerAdded(this.builder);
		configurer.beforeMockMvcCreated(this.builder, this.mockContext);
		assertFilterAdded(this.filter);
	}

	@Test
	public void beforeMockMvcCreatedNoFilter() {
		SecurityMockMvcConfigurer configurer = new SecurityMockMvcConfigurer();
		configurer.afterConfigurerAdded(this.builder);
		assertThatIllegalStateException().isThrownBy(() -> configurer.beforeMockMvcCreated(this.builder, this.mockContext));
	}

	private void assertFilterAdded(Filter filter) {
		ArgumentCaptor<SecurityMockMvcConfigurer.DelegateFilter> filterArg = ArgumentCaptor
			.forClass(SecurityMockMvcConfigurer.DelegateFilter.class);
		verify(this.builder).addFilters(filterArg.capture());
		assertThat(filterArg.getValue().getDelegate()).isEqualTo(filter);
	}

	private void returnFilterBean() {
		given(this.context.containsBean(WebSecurityConfiguration.DEFAULT_FILTER_NAME)).willReturn(true);
		given(this.context.getBean(WebSecurityConfiguration.DEFAULT_FILTER_NAME, Filter.class)).willReturn(this.beanFilter);
	}

}

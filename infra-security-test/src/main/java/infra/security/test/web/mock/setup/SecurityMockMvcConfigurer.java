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

import org.jspecify.annotations.Nullable;

import infra.context.ApplicationContext;
import infra.security.config.annotation.web.configuration.WebSecurityConfiguration;
import infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.test.web.mock.setup.ConfigurableMockMvcBuilder;
import infra.test.web.mock.setup.MockMvcConfigurer;
import infra.util.Assert;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.api.MockContext;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.testSecurityContext;

/**
 * Configures INFRA Security by adding the infraSecurityFilterChain and adding the
 * {@link SecurityMockMvcRequestCustomizers#testSecurityContext()}
 * .
 *
 * @author Rob Winch
 */
final class SecurityMockMvcConfigurer implements MockMvcConfigurer {

  private final DelegateFilter delegateFilter;

  /**
   * Creates a new instance
   */
  SecurityMockMvcConfigurer() {
    this.delegateFilter = new DelegateFilter();
  }

  /**
   * Creates a new instance with the provided {@link infra.web.Filter}
   *
   * @param infraSecurityFilterChain the {@link infra.web.Filter} to use
   */
  SecurityMockMvcConfigurer(Filter infraSecurityFilterChain) {
    this.delegateFilter = new DelegateFilter(infraSecurityFilterChain);
  }

  @Override
  public void afterConfigurerAdded(ConfigurableMockMvcBuilder<?> builder) {
    builder.addFilters(this.delegateFilter);
  }

  @Override
  public MockRequestCustomizer beforeMockMvcCreated(ConfigurableMockMvcBuilder<?> builder, MockContext mockContext) {
    String securityBeanId = WebSecurityConfiguration.DEFAULT_FILTER_NAME;
    ApplicationContext context = mockContext.getApplicationContext();
    if (getInfraSecurityFilterChain() == null && context.containsBean(securityBeanId)) {
      setInfraSecurityFilterChain(context.getBean(securityBeanId, Filter.class));
    }

    Assert.state(getInfraSecurityFilterChain() != null,
            () -> "infraSecurityFilterChain cannot be null. Ensure a Bean with the name " + securityBeanId
                    + " implementing Filter is present or inject the Filter to be used.");
    return testSecurityContext();
  }

  private void setInfraSecurityFilterChain(Filter filter) {
    this.delegateFilter.setDelegate(filter);
  }

  private Filter getInfraSecurityFilterChain() {
    return this.delegateFilter.delegate;
  }

  /**
   * Allows adding in {@link #afterConfigurerAdded(ConfigurableMockMvcBuilder)} to
   * preserve Filter order and then lazily set the delegate in
   * {@link #beforeMockMvcCreated(ConfigurableMockMvcBuilder, MockContext)}.
   *
   * {@link infra.web.filter.DelegatingFilterProxy} is not used because it
   * is not easy to lazily set the delegate or get the delegate which is necessary for
   * the test infrastructure.
   */
  static class DelegateFilter implements Filter {

    @SuppressWarnings("NullAway.Init")
    private Filter delegate;

    DelegateFilter() {
    }

    DelegateFilter(Filter delegate) {
      this.delegate = delegate;
    }

    void setDelegate(Filter delegate) {
      this.delegate = delegate;
    }

    Filter getDelegate() {
      Filter result = this.delegate;
      Assert.state(result != null,
              () -> "delegate cannot be null. Ensure a Bean with the name " + WebSecurityConfiguration.DEFAULT_FILTER_NAME
                      + " implementing Filter is present or inject the Filter to be used.");
      return result;
    }

    @Override
    public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
      getDelegate().doFilter(request, chain);
    }

    @Override
    public boolean equals(@Nullable Object obj) {
      return getDelegate().equals(obj);
    }

    @Override
    public int hashCode() {
      return getDelegate().hashCode();
    }

    @Override
    public String toString() {
      return getDelegate().toString();
    }

  }

}

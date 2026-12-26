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

package infra.security.test.web.servlet.setup;

import infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers;
import infra.util.Assert;
import infra.test.web.mock.setup.MockMvcConfigurer;
import infra.web.Filter;

/**
 * Provides Security related
 * {@link infra.test.web.mock.setup.MockMvcConfigurer} implementations.
 *
 * @author Rob Winch
 */
public final class SecurityMockMvcConfigurers {

  private SecurityMockMvcConfigurers() {
  }

  /**
   * Configures the MockMvcBuilder for use with INFRA Security. Specifically the
   * configurer adds the Spring Bean named "infraSecurityFilterChain" as a Filter. It
   * will also ensure that the TestSecurityContextHolder is leveraged for each request
   * by applying
   * {@link SecurityMockMvcRequestCustomizers#testSecurityContext()}
   * .
   *
   * @return the {@link infra.test.web.mock.setup.MockMvcConfigurer} to
   * use
   */
  public static MockMvcConfigurer infraSecurity() {
    return new SecurityMockMvcConfigurer();
  }

  /**
   * Configures the MockMvcBuilder for use with INFRA Security. Specifically the
   * configurer adds the provided Filter. It will also ensure that the
   * TestSecurityContextHolder is leveraged for each request by applying
   * {@link SecurityMockMvcRequestCustomizers#testSecurityContext()}
   * .
   *
   * @param chain the Filter to be added
   * @return the {@link infra.test.web.mock.setup.MockMvcConfigurer} to
   * use
   */
  public static MockMvcConfigurer infraSecurity(Filter chain) {
    Assert.notNull(chain, "securityFilterChain is required");
    return new SecurityMockMvcConfigurer(chain);
  }

}

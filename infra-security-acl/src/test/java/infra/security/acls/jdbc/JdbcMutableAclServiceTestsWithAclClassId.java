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

package infra.security.acls.jdbc;

import org.junit.jupiter.api.Test;
import infra.test.context.ContextConfiguration;
import infra.transaction.annotation.Transactional;

import java.util.UUID;

import infra.security.acls.TargetObjectWithUUID;
import infra.security.acls.domain.ObjectIdentityImpl;
import infra.security.acls.model.ObjectIdentity;
import infra.security.core.context.SecurityContextHolder;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration tests the ACL system using ACL class id type of UUID and using an in-memory
 * database.
 *
 * @author Paul Wheeler
 */
@ContextConfiguration(locations = { "/jdbcMutableAclServiceTestsWithAclClass-context.xml" })
public class JdbcMutableAclServiceTestsWithAclClassId extends JdbcMutableAclServiceTests {

  private static final String TARGET_CLASS_WITH_UUID = TargetObjectWithUUID.class.getName();

  private final ObjectIdentity topParentOid = new ObjectIdentityImpl(TARGET_CLASS_WITH_UUID, UUID.randomUUID());

  private final ObjectIdentity middleParentOid = new ObjectIdentityImpl(TARGET_CLASS_WITH_UUID, UUID.randomUUID());

  private final ObjectIdentity childOid = new ObjectIdentityImpl(TARGET_CLASS_WITH_UUID, UUID.randomUUID());

  @Override
  protected String getSqlClassPathResource() {
    return "createAclSchemaWithAclClassIdType.sql";
  }

  @Override
  protected ObjectIdentity getTopParentOid() {
    return this.topParentOid;
  }

  @Override
  protected ObjectIdentity getMiddleParentOid() {
    return this.middleParentOid;
  }

  @Override
  protected ObjectIdentity getChildOid() {
    return this.childOid;
  }

  @Override
  protected String getTargetClass() {
    return TARGET_CLASS_WITH_UUID;
  }

  @Test
  @Transactional
  public void identityWithUuidIdIsSupportedByCreateAcl() {
    SecurityContextHolder.getContext().setAuthentication(getAuth());
    UUID id = UUID.randomUUID();
    ObjectIdentity oid = new ObjectIdentityImpl(TARGET_CLASS_WITH_UUID, id);
    getJdbcMutableAclService().createAcl(oid);
    assertThat(getJdbcMutableAclService().readAclById(new ObjectIdentityImpl(TARGET_CLASS_WITH_UUID, id)))
            .isNotNull();
  }

}

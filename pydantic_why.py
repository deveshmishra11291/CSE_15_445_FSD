from pydantic import Basemodel,EmailStr,AnyUrl,Field
from typing import List,Dict,Optional,Annotated
class Patient(Basemodel):
    name:Annotated[str,Field(max_length=50,title='none of patient',description='the name of the patient in less than 50 chars',examples=['Nitish','Amit'])] = Field(max_length=50)
    email:EmailStr
    linkedin_url:AnyUrl
    age:int
    weight:float(gt=0)
    married:bool = False
    allergies:Optional[List][str] =Field(max_length=5)
    contact_details:Dict[str,str]

def update_patient_data(patient:Patient):
    print(patient.name)
    print(patient.age)
    print(patient.allergies)

